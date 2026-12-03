from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.engine.evaluator import evaluate_rule
from app.engine.loader import get_rule_by_id, load_rules
from app.engine.transpiler import transpile_rule
from app.ingestion.normalizer import normalize_raw_event
from app.models import Alert, RuleState
from app.schemas import RuleTestIn, RuleToggleIn

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("")
def list_rules(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rules = load_rules()
    states = {rs.rule_id: rs.enabled for rs in db.scalars(select(RuleState)).all()}
    hits = Counter(db.scalars(select(Alert.rule_id)).all())

    output = []
    for r in rules:
        enabled = states.get(r.id, r.enabled)
        output.append(
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "severity": r.severity,
                "enabled": enabled,
                "log_sources": r.log_sources,
                "rule_type": r.rule_type,
                "window_minutes": r.window_minutes,
                "mitre_attack": r.mitre_attack.model_dump(),
                "false_positives": r.false_positives,
                "triage_runbook": r.triage_runbook,
                "recommended_actions": r.recommended_actions,
                "source_file": r.source_file,
                "raw_yaml": r.raw_yaml,
                "transpiled_queries": transpile_rule(r),
                "alert_hits": hits.get(r.id, 0),
            }
        )
    return output


@router.patch("/{rule_id}/toggle")
def toggle_rule(
    rule_id: str, payload: RuleToggleIn, db: Session = Depends(get_db)
) -> dict[str, Any]:
    rule = get_rule_by_id(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found")

    state = db.get(RuleState, rule_id)
    if state is None:
        state = RuleState(rule_id=rule_id, enabled=payload.enabled)
        db.add(state)
    else:
        state.enabled = payload.enabled
    db.commit()
    return {"rule_id": rule_id, "enabled": payload.enabled}


@router.post("/{rule_id}/test")
def test_rule_live(rule_id: str, payload: RuleTestIn) -> dict[str, Any]:
    """Dry-run a single YAML detection rule against arbitrary raw CloudTrail/Okta events."""
    rule = get_rule_by_id(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found")

    normalized = []
    for idx, raw in enumerate(payload.events):
        try:
            normalized.append(normalize_raw_event(raw))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Event #{idx + 1}: {exc}") from exc

    matches = evaluate_rule(rule, normalized)
    return {
        "rule_id": rule.id,
        "events_tested": len(normalized),
        "triggered": len(matches) > 0,
        "match_count": len(matches),
        "matches": [
            {
                "actor_id": m.actor_id,
                "summary": m.summary,
                "matched_event_ids": m.matched_event_ids,
                "evidence": m.evidence,
                "event_time": m.event_time.isoformat(),
            }
            for m in matches
        ],
    }
