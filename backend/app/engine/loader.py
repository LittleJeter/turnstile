from pathlib import Path

import yaml

from app.config import settings
from app.engine.schema import DetectionRule


def load_rules(rules_dir: Path | None = None) -> list[DetectionRule]:
    target_dir = rules_dir or settings.rules_dir
    if not target_dir.exists():
        return []

    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()
    for path in sorted(target_dir.glob("*.yaml")):
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
        if not isinstance(data, dict):
            raise ValueError(f"Rule file {path.name} must contain a YAML mapping")
        rule = DetectionRule.model_validate(data)
        if rule.id in seen_ids:
            raise ValueError(f"Duplicate rule id '{rule.id}' in {path.name}")
        seen_ids.add(rule.id)
        rule.raw_yaml = raw_text
        rule.source_file = path.name
        rules.append(rule)
    return rules


def get_rule_by_id(rule_id: str, rules_dir: Path | None = None) -> DetectionRule | None:
    for rule in load_rules(rules_dir):
        if rule.id == rule_id:
            return rule
    return None
