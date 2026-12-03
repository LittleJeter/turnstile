from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class NormalizedEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uid: str
    source_type: str
    ocsf_class_uid: int
    ocsf_class_name: str
    activity_name: str
    event_time: datetime
    actor_id: str
    actor_email: str | None = None
    actor_type: str
    target_resource: str | None = None
    src_ip: str | None = None
    geo_country: str | None = None
    geo_city: str | None = None
    geo_lat: float | None = None
    geo_lon: float | None = None
    user_agent: str | None = None
    status: str
    error_code: str | None = None
    scenario_tag: str | None = None
    raw_event: dict[str, Any] = Field(default_factory=dict)


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    rule_name: str
    severity: str
    source_types: list[str]
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    actor_id: str
    summary: str
    matched_event_ids: list[str]
    evidence: dict[str, Any]
    recommended_actions: list[str]
    actions_taken: list[dict[str, Any]] = Field(default_factory=list)
    blast_radius_score: int | None = None
    blast_radius_tier: str
    blast_radius_details: dict[str, Any]
    event_time: datetime
    created_at: datetime
    incident_id: int | None = None


class PlaybookExecutionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int | None = None
    actor_id: str
    action_type: str
    action_label: str
    status: str
    parameters: dict[str, Any]
    summary: str
    generated_artifacts: dict[str, Any]
    executed_by: str
    executed_at: datetime


class IncidentSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    severity: str
    status: str
    actor_id: str
    actor_display: str
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    max_blast_radius: int | None = None
    alert_count: int
    summary: str
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class IdentityNodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    node_type: str
    provider: str
    display_name: str
    email: str | None = None
    arn: str | None = None
    privilege_level: str
    criticality: int
    mfa_enabled: bool
    is_suspended: bool
    quarantine_policy_attached: bool
    sessions_revoked_at: datetime | None = None
    active_access_keys: list[dict[str, Any]]
    aliases: list[str]
    meta: dict[str, Any]


class BlastRadiusOut(BaseModel):
    actor_id: str
    resolved_node_id: str | None = None
    is_known_identity: bool = True
    score: int | None = None
    tier: str
    reachable_crown_jewels: list[dict[str, Any]]
    paths: list[list[dict[str, Any]]]
    graph_nodes: list[dict[str, Any]]
    graph_edges: list[dict[str, Any]]
    identity: IdentityNodeOut | None = None


class IncidentDetailOut(IncidentSummaryOut):
    notes: list[dict[str, Any]]
    alerts: list[AlertOut]
    timeline_events: list[NormalizedEventOut]
    blast_radius: BlastRadiusOut
    playbooks: list[PlaybookExecutionOut]


class IncidentUpdateIn(BaseModel):
    status: str | None = Field(
        default=None, pattern="^(open|investigating|contained|resolved_tp|resolved_fp)$"
    )
    note: str | None = Field(default=None, min_length=1, max_length=2000)
    author: str = Field(default="soc-analyst", min_length=1, max_length=128)


class PlaybookExecuteIn(BaseModel):
    incident_id: int | None = None
    alert_id: int | None = None
    actor_id: str
    action_type: str = Field(
        pattern="^(revoke_okta_sessions|attach_iam_deny_all|disable_iam_access_keys|revoke_role_sessions|restore_identity_access)$"
    )
    executed_by: str = "soc-analyst"


class RuleToggleIn(BaseModel):
    enabled: bool


class RuleTestIn(BaseModel):
    events: list[dict[str, Any]]


class IngestResponseOut(BaseModel):
    events_ingested: int
    events_skipped_duplicate: int
    alerts_created: int
    incidents_affected: list[int]
    source_breakdown: dict[str, int]
