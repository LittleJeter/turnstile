# Turnstile SQLAlchemy 2.0 ORM Models
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class NormalizedEvent(Base):
    """OCSF-aligned canonical cloud & identity security event."""

    __tablename__ = "normalized_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    source_type: Mapped[str] = mapped_column(String(32), index=True)  # aws_cloudtrail | okta
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, index=True)  # 3001 | 3002 | 6003
    ocsf_class_name: Mapped[str] = mapped_column(String(64))
    activity_name: Mapped[str] = mapped_column(String(128), index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    actor_id: Mapped[str] = mapped_column(String(256), index=True)
    actor_email: Mapped[str | None] = mapped_column(String(256), index=True, nullable=True)
    actor_type: Mapped[str] = mapped_column(String(64), default="unknown")
    target_resource: Mapped[str | None] = mapped_column(String(512), nullable=True)

    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geo_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geo_city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    geo_lat: Mapped[float | None] = mapped_column(Float, nullable=True)
    geo_lon: Mapped[float | None] = mapped_column(Float, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)

    status: Mapped[str] = mapped_column(String(32), default="SUCCESS")  # SUCCESS | FAILURE
    error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    scenario_tag: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    raw_event: Mapped[dict] = mapped_column(JSON, default=dict)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Incident(Base):
    """Correlated multi-alert cloud identity security incident."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16), index=True)  # critical | high | medium | low
    status: Mapped[str] = mapped_column(
        String(32), default="open", index=True
    )  # open | investigating | contained | resolved_tp | resolved_fp
    actor_id: Mapped[str] = mapped_column(String(256), index=True)
    actor_display: Mapped[str] = mapped_column(String(256))
    mitre_tactics: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    max_blast_radius: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    playbooks: Mapped[list["PlaybookExecution"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class Alert(Base):
    """Detection rule match enriched with IAM blast radius."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dedupe_key: Mapped[str] = mapped_column(String(256), unique=True, index=True)
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    rule_name: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    source_types: Mapped[list] = mapped_column(JSON, default=list)
    mitre_tactic: Mapped[str] = mapped_column(String(128))
    mitre_technique_id: Mapped[str] = mapped_column(String(32), index=True)
    mitre_technique_name: Mapped[str] = mapped_column(String(128))

    actor_id: Mapped[str] = mapped_column(String(256), index=True)
    summary: Mapped[str] = mapped_column(Text)
    matched_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    recommended_actions: Mapped[list] = mapped_column(JSON, default=list)
    actions_taken: Mapped[list] = mapped_column(JSON, default=list)

    blast_radius_score: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    blast_radius_tier: Mapped[str] = mapped_column(String(16), default="unknown")
    blast_radius_details: Mapped[dict] = mapped_column(JSON, default=dict)

    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    incident_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )

    incident: Mapped[Incident | None] = relationship(back_populates="alerts")


class IdentityNode(Base):
    """Okta / AWS IAM identity or crown-jewel resource node."""

    __tablename__ = "identity_nodes"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    node_type: Mapped[str] = mapped_column(
        String(32), index=True
    )  # user | group | aws_role | aws_policy | resource
    provider: Mapped[str] = mapped_column(String(32))  # okta | aws
    display_name: Mapped[str] = mapped_column(String(256))
    email: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    arn: Mapped[str | None] = mapped_column(String(512), nullable=True)
    privilege_level: Mapped[str] = mapped_column(
        String(32), default="standard"
    )  # standard | elevated | admin | crown_jewel
    criticality: Mapped[int] = mapped_column(Integer, default=10)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_suspended: Mapped[bool] = mapped_column(Boolean, default=False)
    quarantine_policy_attached: Mapped[bool] = mapped_column(Boolean, default=False)
    sessions_revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    active_access_keys: Mapped[list] = mapped_column(JSON, default=list)
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)


class IdentityEdge(Base):
    """Directed IAM / group / assumption / resource access relationship."""

    __tablename__ = "identity_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("identity_nodes.id", ondelete="CASCADE"), index=True
    )
    target_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("identity_nodes.id", ondelete="CASCADE"), index=True
    )
    relation: Mapped[str] = mapped_column(
        String(32)
    )  # MEMBER_OF | CAN_ASSUME | HAS_POLICY | ACCESSES
    description: Mapped[str] = mapped_column(String(256), default="")


class PlaybookExecution(Base):
    """Immutable audit log of simulated containment actions."""

    __tablename__ = "playbook_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_id: Mapped[str] = mapped_column(String(256), index=True)
    action_type: Mapped[str] = mapped_column(String(64))
    action_label: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32), default="simulated_success")
    parameters: Mapped[dict] = mapped_column(JSON, default=dict)
    summary: Mapped[str] = mapped_column(Text)
    generated_artifacts: Mapped[dict] = mapped_column(JSON, default=dict)
    executed_by: Mapped[str] = mapped_column(String(128), default="soc-analyst")
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    incident: Mapped[Incident | None] = relationship(back_populates="playbooks")


class RuleState(Base):
    """Persisted toggle state for Detection-as-Code YAML rules."""

    __tablename__ = "rule_states"

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )
