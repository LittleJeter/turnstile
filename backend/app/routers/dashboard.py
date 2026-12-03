from collections import Counter, defaultdict
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.engine.loader import load_rules
from app.models import Alert, IdentityNode, Incident, NormalizedEvent, PlaybookExecution, RuleState
from app.services.blast_radius import compute_blast_radius

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

STRUCTURAL_BLIND_SPOTS = [
    {
        "area": "S3 & DynamoDB Data-Plane Events",
        "detail": "Management-plane CloudTrail logs do not capture bulk GetObject/Query exfiltration unless Data Events are explicitly enabled.",
    },
    {
        "area": "Microsoft Entra ID & GCP Audit Logs",
        "detail": "Not ingested in this workspace; identity federation paths terminating outside Okta and AWS are out of visibility.",
    },
    {
        "area": "Workload & Host Runtime Telemetry",
        "detail": "Post-exploitation inside EC2/EKS containers after role assumption requires runtime/EDR telemetry beyond control-plane logs.",
    },
]

ARCHITECTURAL_INVARIANTS = [
    {
        "name": "Deterministic Detection Core",
        "detail": "Every rule, geo-velocity check, and BFS exposure score runs deterministically with zero LLM dependency.",
    },
    {
        "name": "Unmapped Identity = Unknown Exposure",
        "detail": "Principals absent from the IAM graph render as Unknown rather than receiving a fabricated low numeric score.",
    },
    {
        "name": "Analyst-Only Resolution & Dry-Run Boundary",
        "detail": "Simulated playbooks contain incidents and log onto alerts, but never execute host shell commands or mark an incident Resolved.",
    },
]


@router.get("/summary")
def get_dashboard_summary(db: Session = Depends(get_db)) -> dict[str, Any]:
    total_events = db.scalar(select(func.count(NormalizedEvent.id))) or 0
    alerts = db.scalars(select(Alert).order_by(Alert.event_time.desc())).all()
    incidents = db.scalars(select(Incident).order_by(Incident.last_seen.desc())).all()
    playbooks_count = db.scalar(select(func.count(PlaybookExecution.id))) or 0

    open_incidents = [i for i in incidents if i.status in {"open", "investigating"}]
    contained_incidents = [i for i in incidents if i.status == "contained"]

    severity_counts = Counter(a.severity for a in alerts)
    incident_severity_counts = Counter(i.severity for i in incidents)

    source_rows = db.execute(
        select(NormalizedEvent.source_type, func.count(NormalizedEvent.id)).group_by(
            NormalizedEvent.source_type
        )
    ).all()
    source_counts = {src: cnt for src, cnt in source_rows}

    ocsf_rows = db.execute(
        select(NormalizedEvent.ocsf_class_name, func.count(NormalizedEvent.id)).group_by(
            NormalizedEvent.ocsf_class_name
        )
    ).all()
    ocsf_counts = {name: cnt for name, cnt in ocsf_rows}

    rules = load_rules()
    disabled_ids = {
        rs.rule_id
        for rs in db.scalars(select(RuleState).where(RuleState.enabled.is_(False))).all()
    }
    alert_hits_by_rule = Counter(a.rule_id for a in alerts)

    mitre_by_tactic: dict[str, list[dict[str, Any]]] = defaultdict(list)
    disabled_rules_blind_spots: list[dict[str, str]] = []
    for r in rules:
        is_enabled = r.enabled and r.id not in disabled_ids
        if not is_enabled:
            disabled_rules_blind_spots.append(
                {
                    "area": f"Rule Disabled: {r.id} ({r.mitre_attack.technique_id})",
                    "detail": f"{r.name} is currently turned off; matching telemetry will not generate detections.",
                }
            )
        mitre_by_tactic[r.mitre_attack.tactic].append(
            {
                "rule_id": r.id,
                "rule_name": r.name,
                "technique_id": r.mitre_attack.technique_id,
                "technique_name": r.mitre_attack.technique_name,
                "severity": r.severity,
                "enabled": is_enabled,
                "alert_hits": alert_hits_by_rule.get(r.id, 0),
                "log_sources": r.log_sources,
            }
        )

    tactic_order = [
        "Initial Access",
        "Credential Access",
        "Discovery",
        "Privilege Escalation",
        "Persistence",
        "Lateral Movement",
        "Defense Evasion",
    ]
    ordered_mitre = [
        {"tactic": t, "techniques": mitre_by_tactic[t]}
        for t in tactic_order
        if t in mitre_by_tactic
    ]
    for t, items in mitre_by_tactic.items():
        if t not in tactic_order:
            ordered_mitre.append({"tactic": t, "techniques": items})

    users = db.scalars(select(IdentityNode).where(IdentityNode.node_type == "user")).all()
    alerts_by_actor = Counter(a.actor_id for a in alerts)
    top_identities = []
    for u in users:
        actor_key = (u.email or u.id).lower()
        br = compute_blast_radius(db, actor_key)
        top_identities.append(
            {
                "id": u.id,
                "display_name": u.display_name,
                "email": u.email,
                "provider": u.provider,
                "privilege_level": u.privilege_level,
                "blast_radius_score": br["score"],
                "blast_radius_tier": br["tier"],
                "crown_jewel_count": len(br["reachable_crown_jewels"]),
                "alert_count": alerts_by_actor.get(actor_key, 0),
                "is_quarantined": u.is_suspended or u.quarantine_policy_attached,
            }
        )
    top_identities.sort(
        key=lambda x: (x["alert_count"], x["blast_radius_score"] or -1), reverse=True
    )

    active_rules = sum(1 for r in rules if r.enabled and r.id not in disabled_ids)
    high_risk_identities = sum(
        1 for u in top_identities if (u["blast_radius_score"] or 0) >= 70
    )
    unmapped_alerts = sum(1 for a in alerts if a.blast_radius_score is None)

    return {
        "kpis": {
            "total_events": total_events,
            "total_alerts": len(alerts),
            "critical_alerts": severity_counts.get("critical", 0),
            "open_incidents": len(open_incidents),
            "contained_incidents": len(contained_incidents),
            "total_incidents": len(incidents),
            "active_rules": active_rules,
            "total_rules": len(rules),
            "high_risk_identities": high_risk_identities,
            "unmapped_alerts": unmapped_alerts,
            "playbooks_executed": playbooks_count,
        },
        "alert_severity_breakdown": {
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
        },
        "incident_severity_breakdown": {
            "critical": incident_severity_counts.get("critical", 0),
            "high": incident_severity_counts.get("high", 0),
            "medium": incident_severity_counts.get("medium", 0),
            "low": incident_severity_counts.get("low", 0),
        },
        "source_breakdown": source_counts,
        "ocsf_class_breakdown": ocsf_counts,
        "mitre_coverage": ordered_mitre,
        "top_identities": top_identities[:6],
        "blind_spots": [*disabled_rules_blind_spots, *STRUCTURAL_BLIND_SPOTS],
        "invariants": ARCHITECTURAL_INVARIANTS,
    }
