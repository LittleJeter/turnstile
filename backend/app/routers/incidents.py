from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, Incident, NormalizedEvent, PlaybookExecution
from app.schemas import IncidentDetailOut, IncidentSummaryOut, IncidentUpdateIn
from app.services.blast_radius import compute_blast_radius

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=list[IncidentSummaryOut])
def list_incidents(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Incident]:
    stmt = select(Incident).order_by(Incident.last_seen.desc())
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    items = db.scalars(stmt).all()
    if q:
        needle = q.lower()
        items = [
            i
            for i in items
            if needle in i.title.lower()
            or needle in i.actor_id.lower()
            or needle in i.actor_display.lower()
            or needle in i.summary.lower()
        ]
    return list(items)


def _collect_incident_timeline(db: Session, incident: Incident, alerts: list[Alert]) -> list[NormalizedEvent]:
    matched_uids: set[str] = set()
    for a in alerts:
        for uid in a.matched_event_ids or []:
            matched_uids.add(str(uid))

    if not matched_uids:
        return []
    events = db.scalars(
        select(NormalizedEvent)
        .where(NormalizedEvent.event_uid.in_(matched_uids))
        .order_by(NormalizedEvent.event_time.asc())
    ).all()
    return list(events)


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident_detail(incident_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    alerts = list(
        db.scalars(
            select(Alert)
            .where(Alert.incident_id == incident.id)
            .order_by(Alert.event_time.asc())
        ).all()
    )
    timeline = _collect_incident_timeline(db, incident, alerts)
    blast = compute_blast_radius(db, incident.actor_id)
    playbooks = list(
        db.scalars(
            select(PlaybookExecution)
            .where(PlaybookExecution.incident_id == incident.id)
            .order_by(PlaybookExecution.executed_at.desc())
        ).all()
    )

    return {
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "actor_id": incident.actor_id,
        "actor_display": incident.actor_display,
        "mitre_tactics": incident.mitre_tactics or [],
        "mitre_techniques": incident.mitre_techniques or [],
        "max_blast_radius": incident.max_blast_radius,
        "alert_count": incident.alert_count,
        "summary": incident.summary,
        "notes": incident.notes or [],
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "created_at": incident.created_at,
        "updated_at": incident.updated_at,
        "alerts": alerts,
        "timeline_events": timeline,
        "blast_radius": blast,
        "playbooks": playbooks,
    }


@router.patch("/{incident_id}", response_model=IncidentSummaryOut)
def update_incident(
    incident_id: int, payload: IncidentUpdateIn, db: Session = Depends(get_db)
) -> Incident:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if payload.status:
        incident.status = payload.status
    if payload.note:
        existing_notes = list(incident.notes or [])
        existing_notes.append(
            {
                "author": payload.author,
                "text": payload.note,
                "created_at": datetime.now(UTC).isoformat(),
            }
        )
        incident.notes = existing_notes
    incident.updated_at = datetime.now(UTC)
    db.commit()
    db.refresh(incident)
    return incident


@router.get("/{incident_id}/export")
def export_incident_report(
    incident_id: int,
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
    db: Session = Depends(get_db),
):
    detail = get_incident_detail(incident_id, db)
    if format == "json":
        return IncidentDetailOut.model_validate(detail).model_dump(mode="json")

    exposure_str = (
        f"{detail['max_blast_radius']}/100 ({detail['blast_radius']['tier'].upper()})"
        if detail["max_blast_radius"] is not None
        else "UNKNOWN (Unmapped Principal)"
    )
    lines = [
        f"# Turnstile Incident Report #{detail['id']}: {detail['title']}",
        "",
        f"- **Severity:** {detail['severity'].upper()}",
        f"- **Status:** {detail['status']}",
        f"- **Actor:** {detail['actor_display']} (`{detail['actor_id']}`)",
        f"- **Max Exposure:** {exposure_str}",
        f"- **MITRE ATT&CK Tactics:** {', '.join(detail['mitre_tactics'])}",
        f"- **MITRE ATT&CK Techniques:** {', '.join(detail['mitre_techniques'])}",
        f"- **Timeframe:** {detail['first_seen'].isoformat()} → {detail['last_seen'].isoformat()}",
        "",
        "## Executive Summary",
        detail["summary"],
        "",
        "## Correlated Alerts",
    ]
    for a in detail["alerts"]:
        lines.append(
            f"- **[{a.severity.upper()}] {a.rule_id} — {a.rule_name}** "
            f"(`{a.mitre_technique_id}`): {a.summary}"
        )
        for act in a.actions_taken or []:
            lines.append(
                f"  - *Action Logged ({act['executed_at']} by {act['executed_by']}):* "
                f"**{act['action_label']}** — {act['summary']}"
            )

    lines.extend(["", "## Reachable Crown-Jewel Resources"])
    c_jewels = detail["blast_radius"]["reachable_crown_jewels"]
    if c_jewels:
        for cj in c_jewels:
            lines.append(
                f"- **{cj['display_name']}** ({cj['provider'].upper()}, criticality {cj['criticality']})"
            )
    else:
        lines.append("- None identified in IAM graph.")

    lines.extend(["", "## Containment Playbooks Executed"])
    if detail["playbooks"]:
        for pb in detail["playbooks"]:
            lines.append(
                f"- **{pb.action_label}** ({pb.executed_at.isoformat()} by {pb.executed_by}): {pb.summary}"
            )
    else:
        lines.append("- No containment actions executed yet.")

    return PlainTextResponse("\n".join(lines), media_type="text/markdown")
