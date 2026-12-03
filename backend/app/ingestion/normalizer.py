import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

# Lightweight geo-IP fallback for CloudTrail demo IPs (Okta logs carry native geo context)
DEMO_IP_GEO: dict[str, dict[str, Any]] = {
    "198.51.100.14": {"country": "US", "city": "New York", "lat": 40.7128, "lon": -74.0060},
    "198.51.100.25": {"country": "US", "city": "San Francisco", "lat": 37.7749, "lon": -122.4194},
    "198.51.100.40": {"country": "US", "city": "Austin", "lat": 30.2672, "lon": -97.7431},
    "185.220.101.42": {"country": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
    "45.155.205.91": {"country": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173},
    "91.240.118.172": {"country": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041},
    "203.0.113.88": {"country": "SG", "city": "Singapore", "lat": 1.3521, "lon": 103.8198},
}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

CLOUDTRAIL_AUTH_EVENTS = {
    "ConsoleLogin",
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity",
    "GetSessionToken",
    "GetFederationToken",
}

CLOUDTRAIL_ACCOUNT_CHANGE_EVENTS = {
    "CreateUser",
    "DeleteUser",
    "CreateAccessKey",
    "UpdateAccessKey",
    "DeleteAccessKey",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "CreateRole",
    "UpdateAssumeRolePolicy",
    "CreateOpenIDConnectProvider",
    "CreateSAMLProvider",
    "AddUserToGroup",
}


def _parse_timestamp(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _stable_uid(prefix: str, raw: dict[str, Any]) -> str:
    canonical = json.dumps(raw, sort_keys=True, default=str).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()[:24]
    return f"{prefix}-{digest}"


def _extract_email(text: str | None) -> str | None:
    if not text:
        return None
    match = EMAIL_RE.search(text)
    return match.group(0).lower() if match else None


def _extract_cloudtrail_target(raw: dict[str, Any]) -> str | None:
    params = raw.get("requestParameters") or {}
    if isinstance(params, dict):
        for key in (
            "roleArn",
            "policyArn",
            "userName",
            "roleName",
            "secretId",
            "name",
            "trailName",
            "url",
            "bucketName",
        ):
            val = params.get(key)
            if isinstance(val, str) and val:
                return val
    resources = raw.get("resources")
    if isinstance(resources, list) and resources:
        first = resources[0]
        if isinstance(first, dict) and first.get("ARN"):
            return str(first["ARN"])
    return raw.get("eventSource")


def normalize_cloudtrail_event(
    raw: dict[str, Any], scenario_tag: str | None = None
) -> dict[str, Any]:
    event_name = str(raw.get("eventName") or "UnknownAPI")
    user_identity = raw.get("userIdentity") or {}
    actor_type = str(user_identity.get("type") or "Unknown")

    arn = user_identity.get("arn")
    username = user_identity.get("userName")
    principal_id = user_identity.get("principalId")

    if actor_type == "Root":
        actor_id = str(arn or "arn:aws:iam::000000000000:root")
        actor_email = "root@aws.acme.io"
    else:
        actor_id = str(arn or username or principal_id or "unknown-aws-actor")
        actor_email = _extract_email(arn) or _extract_email(username) or _extract_email(principal_id)

    if event_name in CLOUDTRAIL_AUTH_EVENTS:
        ocsf_uid, ocsf_name = 3002, "Authentication"
    elif event_name in CLOUDTRAIL_ACCOUNT_CHANGE_EVENTS:
        ocsf_uid, ocsf_name = 3001, "Account Change"
    else:
        ocsf_uid, ocsf_name = 6003, "API Activity"

    error_code = raw.get("errorCode")
    resp = raw.get("responseElements") or {}
    console_login_resp = resp.get("ConsoleLogin") if isinstance(resp, dict) else None
    if error_code or console_login_resp == "Failure":
        status = "FAILURE"
    else:
        status = "SUCCESS"

    src_ip = raw.get("sourceIPAddress")
    geo = (raw.get("additionalEventData") or {}).get("geo") if isinstance(
        raw.get("additionalEventData"), dict
    ) else None
    if not isinstance(geo, dict) and src_ip in DEMO_IP_GEO:
        geo = DEMO_IP_GEO[src_ip]
    geo = geo or {}

    event_uid = str(raw.get("eventID") or _stable_uid("ct", raw))

    return {
        "event_uid": event_uid,
        "source_type": "aws_cloudtrail",
        "ocsf_class_uid": ocsf_uid,
        "ocsf_class_name": ocsf_name,
        "activity_name": event_name,
        "event_time": _parse_timestamp(raw.get("eventTime")),
        "actor_id": actor_id,
        "actor_email": actor_email,
        "actor_type": actor_type,
        "target_resource": _extract_cloudtrail_target(raw),
        "src_ip": src_ip,
        "geo_country": geo.get("country"),
        "geo_city": geo.get("city"),
        "geo_lat": geo.get("lat"),
        "geo_lon": geo.get("lon"),
        "user_agent": raw.get("userAgent"),
        "status": status,
        "error_code": str(error_code) if error_code else None,
        "scenario_tag": scenario_tag,
        "raw_event": raw,
    }


def normalize_okta_event(
    raw: dict[str, Any], scenario_tag: str | None = None
) -> dict[str, Any]:
    event_type = str(raw.get("eventType") or "okta.unknown")
    actor = raw.get("actor") or {}
    client = raw.get("client") or {}
    outcome = raw.get("outcome") or {}
    geo_ctx = client.get("geographicalContext") or {}
    geo_coords = geo_ctx.get("geolocation") or {}

    actor_email = actor.get("alternateId")
    if isinstance(actor_email, str):
        actor_email = actor_email.lower()
    actor_id = str(actor_email or actor.get("id") or "unknown-okta-actor")
    actor_type = str(actor.get("type") or "User")

    if event_type.startswith(("user.authentication", "user.session", "policy.evaluate_sign_on")):
        ocsf_uid, ocsf_name = 3002, "Authentication"
    elif event_type.startswith(
        ("user.mfa", "user.account", "group.user_membership", "application.user_membership")
    ):
        ocsf_uid, ocsf_name = 3001, "Account Change"
    else:
        ocsf_uid, ocsf_name = 6003, "API Activity"

    result = str(outcome.get("result") or "SUCCESS").upper()
    status = "SUCCESS" if result in {"SUCCESS", "ALLOW", "CHALLENGE"} else "FAILURE"
    error_code = outcome.get("reason") if status == "FAILURE" else None

    targets = raw.get("target") or []
    target_resource = None
    if isinstance(targets, list) and targets:
        t0 = targets[0]
        if isinstance(t0, dict):
            target_resource = t0.get("alternateId") or t0.get("displayName") or t0.get("id")

    ua = client.get("userAgent") or {}
    raw_ua = ua.get("rawUserAgent") if isinstance(ua, dict) else str(ua)

    event_uid = str(raw.get("uuid") or _stable_uid("okta", raw))

    return {
        "event_uid": event_uid,
        "source_type": "okta",
        "ocsf_class_uid": ocsf_uid,
        "ocsf_class_name": ocsf_name,
        "activity_name": event_type,
        "event_time": _parse_timestamp(raw.get("published")),
        "actor_id": actor_id,
        "actor_email": actor_email,
        "actor_type": actor_type,
        "target_resource": target_resource,
        "src_ip": client.get("ipAddress"),
        "geo_country": geo_ctx.get("country"),
        "geo_city": geo_ctx.get("city"),
        "geo_lat": geo_coords.get("lat"),
        "geo_lon": geo_coords.get("lon"),
        "user_agent": raw_ua,
        "status": status,
        "error_code": str(error_code) if error_code else None,
        "scenario_tag": scenario_tag,
        "raw_event": raw,
    }


def detect_source_type(raw: dict[str, Any]) -> str:
    if "eventName" in raw and ("eventSource" in raw or "userIdentity" in raw):
        return "aws_cloudtrail"
    if "eventType" in raw and ("actor" in raw or "published" in raw or "outcome" in raw):
        return "okta"
    raise ValueError(
        "Unrecognized event format. Expected AWS CloudTrail (eventName/userIdentity) "
        "or Okta System Log (eventType/actor)."
    )


def normalize_raw_event(
    raw: dict[str, Any], scenario_tag: str | None = None
) -> dict[str, Any]:
    source = detect_source_type(raw)
    if source == "aws_cloudtrail":
        return normalize_cloudtrail_event(raw, scenario_tag=scenario_tag)
    return normalize_okta_event(raw, scenario_tag=scenario_tag)


def parse_log_payload(content: bytes | str) -> list[dict[str, Any]]:
    """Parse AWS CloudTrail JSON (Records wrapper), JSON arrays, single objects, or NDJSON."""
    text = content.decode("utf-8") if isinstance(content, bytes) else content
    text = text.strip()
    if not text:
        return []

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        # Fallback to NDJSON (one JSON object per line)
        records: list[dict[str, Any]] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {idx}: {exc.msg}") from exc
            if isinstance(obj, dict) and isinstance(obj.get("Records"), list):
                records.extend(r for r in obj["Records"] if isinstance(r, dict))
            elif isinstance(obj, dict):
                records.append(obj)
        return records

    if isinstance(parsed, dict):
        if isinstance(parsed.get("Records"), list):
            return [r for r in parsed["Records"] if isinstance(r, dict)]
        if isinstance(parsed.get("events"), list):
            return [r for r in parsed["events"] if isinstance(r, dict)]
        return [parsed]
    if isinstance(parsed, list):
        return [r for r in parsed if isinstance(r, dict)]
    raise ValueError("Unsupported JSON top-level structure; expected object or list of events.")
