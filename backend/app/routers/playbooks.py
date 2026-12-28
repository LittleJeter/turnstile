from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import PlaybookExecution
from app.schemas import PlaybookExecuteIn, PlaybookExecutionOut
from app.services.playbooks import PLAYBOOK_CATALOG, execute_playbook

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


@router.get("/catalog")
def get_playbook_catalog() -> list[dict[str, Any]]:
    return [{"action_type": k, **v} for k, v in PLAYBOOK_CATALOG.items()]


@router.post("/execute", response_model=PlaybookExecutionOut)
def run_containment_playbook(
    payload: PlaybookExecuteIn, request: Request, db: Session = Depends(get_db)
) -> PlaybookExecution:
    effective_actor = getattr(request.state, "authenticated_principal", None) or payload.executed_by
    try:
        return execute_playbook(
            db,
            action_type=payload.action_type,
            actor_id=payload.actor_id,
            incident_id=payload.incident_id,
            alert_id=payload.alert_id,
            executed_by=effective_actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/history", response_model=list[PlaybookExecutionOut])
def get_playbook_history(db: Session = Depends(get_db)) -> list[PlaybookExecution]:
    return list(
        db.scalars(
            select(PlaybookExecution).order_by(PlaybookExecution.executed_at.desc()).limit(100)
        ).all()
    )
