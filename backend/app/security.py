from __future__ import annotations

import json
import shlex
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import unquote

from fastapi import HTTPException, Request, UploadFile
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.config import settings

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

WRITE_METHODS = {"POST", "PATCH", "PUT", "DELETE"}


def safe_cli_token(value: str) -> str:
    cleaned = value.replace("\x00", "").replace("\r", "").replace("\n", "").strip()
    return shlex.quote(cleaned)


def is_dotfile_or_traversal_path(raw_path: str) -> bool:
    for candidate in (raw_path, unquote(raw_path), unquote(unquote(raw_path))):
        if "\x00" in candidate or "\\" in candidate:
            return True
        segments = [seg for seg in candidate.split("/") if seg]
        for seg in segments:
            if seg == "..":
                return True
            if seg.startswith(".") and seg != ".well-known":
                return True
    return False


def resolve_api_key_map() -> dict[str, dict[str, str]]:
    if settings.api_keys_json.strip():
        parsed = json.loads(settings.api_keys_json)
        if isinstance(parsed, dict):
            return parsed
    return {}


def extract_bearer_or_api_key(request: Request) -> str | None:
    direct = request.headers.get("X-API-Key")
    if direct:
        return direct.strip()
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self._hits.clear()

    def allow(self, key: str, limit_per_minute: int) -> bool:
        now = time.monotonic()
        window_start = now - 60.0
        q = self._hits[key]
        while q and q[0] < window_start:
            q.popleft()
        if len(q) >= limit_per_minute:
            return False
        q.append(now)
        return True


rate_limiter = SlidingWindowRateLimiter()


class AppSecHardeningMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        raw_target = request.scope.get("raw_path", b"").decode("latin-1", errors="ignore")
        check_path = raw_target.split("?", 1)[0] or request.url.path

        if is_dotfile_or_traversal_path(check_path):
            resp = JSONResponse({"detail": "Not found"}, status_code=404)
            resp.headers.update(SECURITY_HEADERS)
            return resp

        request.state.authenticated_principal = None
        request.state.authenticated_role = None

        token = extract_bearer_or_api_key(request)
        is_api_route = request.url.path.startswith("/api/") and not request.url.path.endswith("/health")
        if is_api_route and (settings.require_auth or token is not None):
            key_map = resolve_api_key_map()
            if not token or token not in key_map:
                resp = JSONResponse(
                    {"detail": "Valid API key or bearer token required"},
                    status_code=401,
                )
                resp.headers.update(SECURITY_HEADERS)
                return resp
            identity = key_map[token]
            role = identity.get("role", "readonly")
            request.state.authenticated_principal = identity.get("principal")
            request.state.authenticated_role = role

            if role == "readonly" and request.method in WRITE_METHODS:
                resp = JSONResponse(
                    {"detail": "Read-only role is not authorized to mutate state"},
                    status_code=403,
                )
                resp.headers.update(SECURITY_HEADERS)
                return resp

        if is_api_route and request.method in WRITE_METHODS:
            client_ip = request.client.host if request.client else "local"
            bucket = f"{client_ip}:{token or 'anon'}"
            if not rate_limiter.allow(bucket, max(1, settings.rate_limit_per_minute)):
                return JSONResponse(
                    {"detail": "Rate limit exceeded; slow down mutating requests"},
                    status_code=429,
                    headers={"Retry-After": "60", **SECURITY_HEADERS},
                )

        response = await call_next(request)
        for hdr, val in SECURITY_HEADERS.items():
            response.headers.setdefault(hdr, val)
        return response


async def read_upload_bounded(file: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(65_536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            await file.close()
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds {max_bytes // (1024 * 1024)} MB limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)
