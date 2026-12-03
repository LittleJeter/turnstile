from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, IdentityNode
from app.schemas import BlastRadiusOut
from app.services.blast_radius import compute_blast_radius

router = APIRouter(prefix="/identities", tags=["identities"])


@router.get("")
def list_identities(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    users = db.scalars(
        select(IdentityNode).where(IdentityNode.node_type == "user").order_by(IdentityNode.criticality.desc())
    ).all()
    alert_counts = Counter(db.scalars(select(Alert.actor_id)).all())

    result = []
    for u in users:
        actor_key = (u.email or u.id).lower()
        br = compute_blast_radius(db, actor_key)
        result.append(
            {
                "id": u.id,
                "display_name": u.display_name,
                "email": u.email,
                "arn": u.arn,
                "provider": u.provider,
                "privilege_level": u.privilege_level,
                "criticality": u.criticality,
                "mfa_enabled": u.mfa_enabled,
                "is_suspended": u.is_suspended,
                "quarantine_policy_attached": u.quarantine_policy_attached,
                "sessions_revoked_at": u.sessions_revoked_at,
                "active_access_keys": u.active_access_keys or [],
                "meta": u.meta or {},
                "blast_radius_score": br["score"],
                "blast_radius_tier": br["tier"],
                "reachable_crown_jewels": br["reachable_crown_jewels"],
                "alert_count": alert_counts.get(actor_key, 0),
            }
        )
    return result


@router.get("/{identity_id:path}/blast-radius", response_model=BlastRadiusOut)
def get_identity_blast_radius(identity_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    result = compute_blast_radius(db, identity_id)
    if result["resolved_node_id"] is None:
        raise HTTPException(status_code=404, detail=f"Identity '{identity_id}' not found in IAM graph")
    return result
