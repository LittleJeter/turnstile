from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.engine.evaluator import RuleMatch, evaluate_rules
from app.engine.loader import load_rules
from app.ingestion.normalizer import normalize_raw_event
from app.models import Alert, Incident, NormalizedEvent, RuleState
from app.services.blast_radius import compute_blast_radius, resolve_identity_node

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def _max_nullable_score(a: int | None, b: int | None) -> int | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def _event_to_dict(ev: NormalizedEvent) -> dict[str, Any]:
    return {
        "event_uid": ev.event_uid,
        "source_type": ev.source_type,
        "ocsf_class_uid": ev.ocsf_class_uid,
        "ocsf_class_name": ev.ocsf_class_name,
        "activity_name": ev.activity_name,
        "event_time": _as_utc(ev.event_time),
        "actor_id": ev.actor_id,
        "actor_email": ev.actor_email,
        "actor_type": ev.actor_type,
        "target_resource": ev.target_resource,
        "src_ip": ev.src_ip,
        "geo_country": ev.geo_country,
        "geo_city": ev.geo_city,
        "geo_lat": ev.geo_lat,
        "geo_lon": ev.geo_lon,
        "user_agent": ev.user_agent,
        "status": ev.status,
        "error_code": ev.error_code,
        "raw_event": ev.raw_event,
    }


def _canonical_actor(db: Session, raw_actor: str) -> tuple[str, str]:
    node = resolve_identity_node(db, raw_actor)
    if node:
        return (node.email or node.id).lower(), f"{node.display_name} ({node.email or node.id})"
    return raw_actor.lower(), raw_actor


def _find_or_create_incident(
    db: Session,
    match: RuleMatch,
    canonical_actor: str,
    actor_display: str,
    blast_score: int | None,
    blast_tier: str,
) -> Incident:
    window = timedelta(minutes=settings.correlation_window_minutes)
    ev_time = _as_utc(match.event_time)

    candidates = db.scalars(
        select(Incident)
        .where(
            Incident.actor_id == canonical_actor,
            Incident.status.in_(["open", "investigating", "contained"]),
        )
        .order_by(Incident.last_seen.desc())
    ).all()

    incident: Incident | None = None
    for cand in candidates:
        first_seen = _as_utc(cand.first_seen)
        last_seen = _as_utc(cand.last_seen)
        if first_seen - window <= ev_time <= last_seen + window:
            incident = cand
            break

    eff_severity = match.rule.severity
    if blast_tier == "critical" and eff_severity == "high":
        eff_severity = "critical"

    if incident is None:
        incident = Incident(
            title=f"Cloud Identity Threat — {actor_display}",
            severity=eff_severity,
            status="open",
            actor_id=canonical_actor,
            actor_display=actor_display,
            mitre_tactics=[match.rule.mitre_attack.tactic],
            mitre_techniques=[match.rule.mitre_attack.technique_id],
            max_blast_radius=blast_score,
            alert_count=1,
            summary=match.summary,
            notes=[],
            first_seen=ev_time,
            last_seen=ev_time,
        )
        db.add(incident)
        db.flush()
    else:
        incident.severity = _max_severity(incident.severity, eff_severity)
        tactics = list(dict.fromkeys([*(incident.mitre_tactics or []), match.rule.mitre_attack.tactic]))
        techs = list(
            dict.fromkeys([*(incident.mitre_techniques or []), match.rule.mitre_attack.technique_id])
        )
        incident.mitre_tactics = tactics
        incident.mitre_techniques = techs
        incident.max_blast_radius = _max_nullable_score(incident.max_blast_radius, blast_score)
        incident.alert_count += 1
        incident.first_seen = min(_as_utc(incident.first_seen), ev_time)
        incident.last_seen = max(_as_utc(incident.last_seen), ev_time)
        if len(tactics) >= 2:
            incident.title = (
                f"Multi-Stage Cloud Identity Attack ({' → '.join(tactics[:3])}) — {actor_display}"
            )
        exposure_text = (
            f"{incident.max_blast_radius}/100" if incident.max_blast_radius is not None else "unmapped"
        )
        incident.summary = (
            f"Correlated {incident.alert_count} alerts across {', '.join(tactics)} "
            f"for {actor_display} (exposure: {exposure_text})."
        )
    return incident


def ingest_and_correlate(
    db: Session, raw_events: list[dict[str, Any]], scenario_tag: str | None = None
) -> dict[str, Any]:
    """Normalize raw CloudTrail/Okta logs, run Detection-as-Code rules, enrich, and correlate."""
    ingested = 0
    skipped = 0
    source_breakdown: dict[str, int] = {}

    for raw in raw_events:
        norm = normalize_raw_event(raw, scenario_tag=scenario_tag)
        exists = db.scalar(
            select(NormalizedEvent.id).where(NormalizedEvent.event_uid == norm["event_uid"])
        )
        if exists:
            skipped += 1
            continue
        db.add(NormalizedEvent(**norm))
        ingested += 1
        src = norm["source_type"]
        source_breakdown[src] = source_breakdown.get(src, 0) + 1

    db.flush()

    all_events = [
        _event_to_dict(ev)
        for ev in db.scalars(
            select(NormalizedEvent).order_by(NormalizedEvent.event_time.asc())
        ).all()
    ]

    disabled_ids = {
        rs.rule_id
        for rs in db.scalars(select(RuleState).where(RuleState.enabled.is_(False))).all()
    }
    rules = load_rules()
    matches = evaluate_rules(rules, all_events, disabled_ids=disabled_ids)

    alerts_created = 0
    affected_incident_ids: set[int] = set()

    for match in matches:
        already = db.scalar(select(Alert.id).where(Alert.dedupe_key == match.dedupe_key))
        if already:
            continue

        canonical_actor, actor_display = _canonical_actor(db, match.actor_id)
        blast = compute_blast_radius(db, canonical_actor)
        incident = _find_or_create_incident(
            db,
            match,
            canonical_actor=canonical_actor,
            actor_display=actor_display,
            blast_score=blast["score"],
            blast_tier=blast["tier"],
        )

        alert = Alert(
            dedupe_key=match.dedupe_key,
            rule_id=match.rule.id,
            rule_name=match.rule.name,
            severity=match.rule.severity,
            source_types=match.source_types,
            mitre_tactic=match.rule.mitre_attack.tactic,
            mitre_technique_id=match.rule.mitre_attack.technique_id,
            mitre_technique_name=match.rule.mitre_attack.technique_name,
            actor_id=canonical_actor,
            summary=match.summary,
            matched_event_ids=match.matched_event_ids,
            evidence=match.evidence,
            recommended_actions=match.rule.recommended_actions,
            actions_taken=[],
            blast_radius_score=blast["score"],
            blast_radius_tier=blast["tier"],
            blast_radius_details={
                "resolved_node_id": blast["resolved_node_id"],
                "is_known_identity": blast["is_known_identity"],
                "reachable_crown_jewels": blast["reachable_crown_jewels"],
                "path_count": len(blast["paths"]),
            },
            event_time=match.event_time,
            incident_id=incident.id,
        )
        db.add(alert)
        alerts_created += 1
        affected_incident_ids.add(incident.id)

    db.commit()
    return {
        "events_ingested": ingested,
        "events_skipped_duplicate": skipped,
        "alerts_created": alerts_created,
        "incidents_affected": sorted(affected_incident_ids),
        "source_breakdown": source_breakdown,
    }
