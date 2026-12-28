from typing import Any

from fastapi import APIRouter, Body, Depends, File, HTTPException, UploadFile
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.ingestion.normalizer import parse_log_payload
from app.ingestion.scenarios import SCENARIOS
from app.models import Alert, IdentityEdge, IdentityNode, Incident, NormalizedEvent, PlaybookExecution
from app.schemas import IngestResponseOut
from app.security import read_upload_bounded
from app.services.blast_radius import seed_identity_graph
from app.services.correlator import ingest_and_correlate

router = APIRouter(prefix="/ingest", tags=["ingest"])


@router.get("/scenarios")
def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "description": s["description"],
            "expected_rules": s["expected_rules"],
            "event_count": len(s["builder"]()),
        }
        for s in SCENARIOS.values()
    ]


@router.post("/scenario/{scenario_id}", response_model=IngestResponseOut)
def replay_scenario(scenario_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    scenario = SCENARIOS.get(scenario_id)
    if not scenario:
        raise HTTPException(status_code=404, detail=f"Unknown scenario '{scenario_id}'")
    events = scenario["builder"]()
    return ingest_and_correlate(db, events, scenario_tag=scenario_id)


@router.post("/upload", response_model=IngestResponseOut)
async def upload_log_file(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> dict[str, Any]:
    max_bytes = settings.max_upload_mb * 1024 * 1024
    content = await read_upload_bounded(file, max_bytes)
    try:
        raw_events = parse_log_payload(content)
        if not raw_events:
            raise HTTPException(status_code=400, detail="No events found in uploaded file")
        if len(raw_events) > 5_000:
            raise HTTPException(status_code=413, detail="Batch exceeds 5,000 events maximum")
        return ingest_and_correlate(db, raw_events, scenario_tag="manual_upload")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/json", response_model=IngestResponseOut)
def ingest_raw_json(
    payload: Any = Body(...), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if isinstance(payload, dict):
        if isinstance(payload.get("Records"), list):
            raw_events = payload["Records"]
        elif isinstance(payload.get("events"), list):
            raw_events = payload["events"]
        else:
            raw_events = [payload]
    elif isinstance(payload, list):
        raw_events = payload
    else:
        raise HTTPException(status_code=400, detail="Expected JSON object or list of events")

    try:
        return ingest_and_correlate(db, raw_events, scenario_tag="api_ingest")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/reset")
def reset_demo_workspace(
    reseed: bool = True, db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Reset events, alerts, incidents, playbooks, and identity quarantine states."""
    db.execute(delete(PlaybookExecution))
    db.execute(delete(Alert))
    db.execute(delete(Incident))
    db.execute(delete(NormalizedEvent))
    db.execute(delete(IdentityEdge))
    db.execute(delete(IdentityNode))
    db.commit()

    seed_identity_graph(db)
    summary: dict[str, Any] = {"reset": True, "reseeded": reseed}
    if reseed:
        total_ingested = 0
        total_alerts = 0
        for sc_id in ("benign_baseline", "okta_mfa_takeover", "leaked_key_exfil", "federated_backdoor"):
            res = ingest_and_correlate(db, SCENARIOS[sc_id]["builder"](), scenario_tag=sc_id)
            total_ingested += res["events_ingested"]
            total_alerts += res["alerts_created"]
        summary["events_ingested"] = total_ingested
        summary["alerts_created"] = total_alerts
    return summary
