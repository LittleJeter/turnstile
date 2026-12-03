import pytest
import yaml

from app.config import settings
from app.engine.evaluator import evaluate_rule, evaluate_rules
from app.engine.loader import get_rule_by_id, load_rules
from app.engine.validate_rules import validate_all
from app.ingestion.normalizer import normalize_raw_event
from app.ingestion.scenarios import SCENARIOS


def _collect_yaml_test_cases():
    cases = []
    for path in sorted(settings.rule_tests_dir.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule_id = data["rule_id"]
        for case in data["cases"]:
            cases.append(
                pytest.param(
                    rule_id,
                    case["events"],
                    case["should_trigger"],
                    id=f"{rule_id}::{case['name']}",
                )
            )
    return cases


def test_detection_as_code_validation_passes():
    ok, errors = validate_all()
    assert ok, f"Rule validation failed: {errors}"


@pytest.mark.parametrize(("rule_id", "raw_events", "should_trigger"), _collect_yaml_test_cases())
def test_yaml_rule_fixture(rule_id: str, raw_events: list[dict], should_trigger: bool):
    rule = get_rule_by_id(rule_id)
    assert rule is not None, f"Rule {rule_id} not found"
    normalized = [normalize_raw_event(ev) for ev in raw_events]
    matches = evaluate_rule(rule, normalized)
    if should_trigger:
        assert len(matches) >= 1, f"Expected {rule_id} to trigger, but got 0 matches"
    else:
        assert len(matches) == 0, f"Expected {rule_id} NOT to trigger, but got {len(matches)} matches"


def test_benign_baseline_produces_zero_false_positives():
    rules = load_rules()
    normalized = [normalize_raw_event(ev) for ev in SCENARIOS["benign_baseline"]["builder"]()]
    matches = evaluate_rules(rules, normalized)
    assert matches == [], f"Unexpected false positives on benign baseline: {[m.rule.id for m in matches]}"


@pytest.mark.parametrize(
    "scenario_id",
    ["okta_mfa_takeover", "leaked_key_exfil", "federated_backdoor"],
)
def test_attack_scenarios_trigger_expected_rules(scenario_id: str):
    rules = load_rules()
    scenario = SCENARIOS[scenario_id]
    normalized = [normalize_raw_event(ev) for ev in scenario["builder"]()]
    matches = evaluate_rules(rules, normalized)
    triggered_ids = {m.rule.id for m in matches}
    expected_ids = set(scenario["expected_rules"])
    assert expected_ids.issubset(triggered_ids), (
        f"Scenario {scenario_id} missed rules: {expected_ids - triggered_ids} (got {triggered_ids})"
    )
