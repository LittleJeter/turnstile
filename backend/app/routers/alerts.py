from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert
from app.schemas import AlertOut

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(
    severity: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    source: str | None = Query(default=None),
    actor: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Alert]:
    stmt = select(Alert).order_by(Alert.event_time.desc())
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if rule_id:
        stmt = stmt.where(Alert.rule_id == rule_id)
    items = list(db.scalars(stmt).all())
    if source:
        items = [a for a in items if source in (a.source_types or [])]
    if actor:
        needle = actor.lower()
        items = [a for a in items if needle in a.actor_id.lower()]
    return items
