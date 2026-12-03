"""CLI validator for Detection-as-Code YAML rules and test fixtures (used in CI)."""

import sys
from pathlib import Path

import yaml

from app.config import settings
from app.engine.loader import load_rules


def validate_all(
    rules_dir: Path | None = None, tests_dir: Path | None = None
) -> tuple[bool, list[str]]:
    r_dir = rules_dir or settings.rules_dir
    t_dir = tests_dir or settings.rule_tests_dir
    errors: list[str] = []

    try:
        rules = load_rules(r_dir)
    except Exception as exc:
        return False, [f"Rule loading/schema error: {exc}"]

    if not rules:
        return False, [f"No YAML rules found in {r_dir}"]

    # Index unit test coverage by rule_id
    coverage: dict[str, dict[str, int]] = {r.id: {"positive": 0, "negative": 0} for r in rules}
    if not t_dir.exists():
        errors.append(f"Rule tests directory does not exist: {t_dir}")
    else:
        for test_file in sorted(t_dir.glob("*.yaml")):
            data = yaml.safe_load(test_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "rule_id" not in data or "cases" not in data:
                errors.append(f"{test_file.name}: must define 'rule_id' and 'cases'")
                continue
            rid = data["rule_id"]
            if rid not in coverage:
                errors.append(f"{test_file.name}: references unknown rule_id '{rid}'")
                continue
            for case in data["cases"]:
                if case.get("should_trigger"):
                    coverage[rid]["positive"] += 1
                else:
                    coverage[rid]["negative"] += 1

    for rule in rules:
        cov = coverage[rule.id]
        if cov["positive"] < 1:
            errors.append(f"{rule.id}: missing positive (should_trigger: true) unit test case")
        if cov["negative"] < 1:
            errors.append(f"{rule.id}: missing negative (should_trigger: false) unit test case")
        if not rule.triage_runbook:
            errors.append(f"{rule.id}: missing analyst triage_runbook guidance")

    return len(errors) == 0, errors


def main() -> int:
    ok, errors = validate_all()
    rules = load_rules() if ok else []
    if not ok:
        print("Detection-as-Code validation FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"Detection-as-Code validation PASSED ({len(rules)} rules verified with pos/neg tests).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
