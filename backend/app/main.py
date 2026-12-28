from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import inspect, select, text

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.ingestion.scenarios import SCENARIOS
from app.models import Alert, NormalizedEvent, PlaybookExecution
from app.routers import alerts, dashboard, identities, incidents, ingest, playbooks, rules
from app.security import AppSecHardeningMiddleware
from app.services.blast_radius import seed_identity_graph
from app.services.correlator import ingest_and_correlate


def bootstrap_database() -> None:
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    if "alerts" in inspector.get_table_names():
        alert_cols = {col["name"] for col in inspector.get_columns("alerts")}
        if "actions_taken" not in alert_cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE alerts ADD COLUMN actions_taken JSON DEFAULT '[]'"))
    with SessionLocal() as db:
        seed_identity_graph(db)
        if settings.seed_on_startup:
            has_events = db.scalar(select(NormalizedEvent.id).limit(1))
            if not has_events:
                for sc_id in (
                    "benign_baseline",
                    "okta_mfa_takeover",
                    "leaked_key_exfil",
                    "federated_backdoor",
                ):
                    ingest_and_correlate(db, SCENARIOS[sc_id]["builder"](), scenario_tag=sc_id)

        # Backfill any previously executed playbooks onto associated alerts if missing
        for pb in db.scalars(select(PlaybookExecution).order_by(PlaybookExecution.executed_at.asc())).all():
            stmt = (
                select(Alert).where(Alert.incident_id == pb.incident_id)
                if pb.incident_id is not None
                else select(Alert).where(Alert.actor_id == pb.actor_id.lower())
            )
            entry = {
                "execution_id": pb.id,
                "action_type": pb.action_type,
                "action_label": pb.action_label,
                "summary": pb.summary,
                "executed_by": pb.executed_by,
                "executed_at": pb.executed_at.isoformat(),
            }
            for al in db.scalars(stmt).all():
                existing = al.actions_taken or []
                if not any(item.get("execution_id") == pb.id for item in existing):
                    al.actions_taken = [*existing, entry]
        db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap_database()
    yield


_is_prod = settings.env.lower() == "production"
app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Cloud Identity Threat Detection & Response (ITDR) & SOC Triage Platform",
    lifespan=lifespan,
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
    openapi_url=None if _is_prod else "/openapi.json",
)

app.add_middleware(AppSecHardeningMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_PREFIX = "/api/v1"
app.include_router(dashboard.router, prefix=API_PREFIX)
app.include_router(incidents.router, prefix=API_PREFIX)
app.include_router(alerts.router, prefix=API_PREFIX)
app.include_router(rules.router, prefix=API_PREFIX)
app.include_router(ingest.router, prefix=API_PREFIX)
app.include_router(playbooks.router, prefix=API_PREFIX)
app.include_router(identities.router, prefix=API_PREFIX)


@app.get("/api/health", tags=["health"])
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}


FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if FRONTEND_DIST.is_dir():
    resolved_dist = FRONTEND_DIST.resolve()
    assets_dir = resolved_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        if full_path:
            candidate = (resolved_dist / full_path).resolve()
            if (
                candidate.is_relative_to(resolved_dist)
                and candidate.is_file()
                and not any(p.startswith(".") for p in candidate.relative_to(resolved_dist).parts)
            ):
                return FileResponse(candidate)
        return FileResponse(resolved_dist / "index.html")

