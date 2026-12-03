import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
RULE_ID_RE = re.compile(r"^ITDR-\d{3}$")


class MitreAttack(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str

    @field_validator("technique_id")
    @classmethod
    def validate_technique_id(cls, value: str) -> str:
        if not MITRE_TECHNIQUE_RE.match(value):
            raise ValueError(f"Invalid MITRE ATT&CK technique_id '{value}' (expected T#### or T####.###)")
        return value


class SequenceStep(BaseModel):
    name: str
    min_count: int = Field(default=1, ge=1)
    match: dict[str, Any] = Field(default_factory=dict)
    any_of: list[dict[str, Any]] = Field(default_factory=list)


class DetectionRule(BaseModel):
    id: str
    name: str
    description: str
    severity: Literal["critical", "high", "medium", "low"]
    enabled: bool = True
    log_sources: list[Literal["aws_cloudtrail", "okta"]] = Field(min_length=1)
    mitre_attack: MitreAttack
    rule_type: Literal["event_match", "threshold", "sequence", "geo_velocity"]

    # event_match & threshold & geo_velocity predicates
    match: dict[str, Any] = Field(default_factory=dict)
    any_of: list[dict[str, Any]] = Field(default_factory=list)

    # threshold / sequence / geo_velocity parameters
    window_minutes: int = Field(default=15, ge=1, le=1440)
    group_by: str = "actor_email"
    threshold_count: int | None = Field(default=None, ge=2)
    distinct_field: str | None = None
    steps: list[SequenceStep] = Field(default_factory=list)

    # geo_velocity parameters
    max_kmh: float = Field(default=900.0, gt=0)
    min_distance_km: float = Field(default=500.0, ge=50)

    # analyst guidance
    false_positives: list[str] = Field(default_factory=list)
    triage_runbook: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)

    # populated at load time
    raw_yaml: str = Field(default="", exclude=True)
    source_file: str = Field(default="", exclude=True)

    @field_validator("id")
    @classmethod
    def validate_rule_id(cls, value: str) -> str:
        if not RULE_ID_RE.match(value):
            raise ValueError(f"Invalid rule id '{value}' (expected ITDR-###)")
        return value

    @model_validator(mode="after")
    def validate_strategy_fields(self) -> "DetectionRule":
        if self.rule_type == "event_match" and not self.match and not self.any_of:
            raise ValueError("event_match rule must specify 'match' or 'any_of'")
        if self.rule_type == "threshold" and self.threshold_count is None:
            raise ValueError("threshold rule must specify 'threshold_count'")
        if self.rule_type == "sequence" and len(self.steps) < 2:
            raise ValueError("sequence rule must specify at least 2 steps")
        return self
