"""Deterministic transpiler converting Turnstile YAML rules into Sigma, SQL, and Splunk SPL starting points."""

from typing import Any

import yaml

from app.engine.schema import DetectionRule


def _extract_activities(match_dict: dict[str, Any]) -> list[str]:
    act = match_dict.get("activity_name")
    if isinstance(act, str):
        return [act]
    if isinstance(act, dict) and isinstance(act.get("in"), list):
        return [str(x) for x in act["in"]]
    return []


def _collect_all_activities(rule: DetectionRule) -> list[str]:
    acts: list[str] = []
    acts.extend(_extract_activities(rule.match))
    for branch in rule.any_of:
        acts.extend(_extract_activities(branch))
    for step in rule.steps:
        acts.extend(_extract_activities(step.match))
        for branch in step.any_of:
            acts.extend(_extract_activities(branch))
    return list(dict.fromkeys(acts))


def to_sigma_yaml(rule: DetectionRule) -> str:
    primary_src = rule.log_sources[0]
    logsource = (
        {"product": "aws", "service": "cloudtrail"}
        if primary_src == "aws_cloudtrail"
        else {"product": "okta", "service": "okta"}
    )
    event_field = "eventName" if primary_src == "aws_cloudtrail" else "eventType"
    activities = _collect_all_activities(rule)

    selection: dict[str, Any] = {}
    if activities:
        selection[event_field] = activities[0] if len(activities) == 1 else activities
    if rule.match.get("actor_type") == "Root":
        selection["userIdentity.type"] = "Root"

    condition = "selection"
    if rule.rule_type == "threshold" and rule.threshold_count:
        condition = f"selection | count({rule.distinct_field or event_field}) by {rule.group_by} >= {rule.threshold_count}"

    sigma_doc: dict[str, Any] = {
        "title": f"{rule.name} (Starting Point)",
        "id": rule.id.lower(),
        "status": "experimental",
        "description": f"{rule.description.strip()} [Verify field mappings against target SIEM before production deployment.]",
        "logsource": logsource,
        "detection": {
            "selection": selection or {"status": "SUCCESS"},
            "condition": condition,
            "timeframe": f"{rule.window_minutes}m",
        },
        "falsepositives": rule.false_positives,
        "level": rule.severity,
        "tags": [
            f"attack.{rule.mitre_attack.tactic.lower().replace(' ', '_')}",
            f"attack.{rule.mitre_attack.technique_id.lower()}",
        ],
    }
    return yaml.safe_dump(sigma_doc, sort_keys=False).strip()


def to_cloudtrail_sql(rule: DetectionRule) -> str:
    activities = _collect_all_activities(rule)
    in_list = ", ".join(f"'{a}'" for a in activities) if activities else "'ConsoleLogin'"

    header = (
        f"-- Starting-point query for {rule.id}: {rule.name}\n"
        "-- Validate table/column names against your CloudTrail Lake or Snowflake OCSF schema.\n"
    )

    if rule.rule_type == "geo_velocity":
        return (
            header
            + "WITH ordered_auth AS (\n"
            "  SELECT actor_email, event_time, src_ip, geo_country, geo_lat, geo_lon,\n"
            "         LAG(event_time) OVER (PARTITION BY actor_email ORDER BY event_time) AS prev_time,\n"
            "         LAG(geo_lat) OVER (PARTITION BY actor_email ORDER BY event_time) AS prev_lat,\n"
            "         LAG(geo_lon) OVER (PARTITION BY actor_email ORDER BY event_time) AS prev_lon\n"
            "  FROM ocsf_authentication_events\n"
            "  WHERE status = 'SUCCESS'\n"
            ")\n"
            "SELECT * FROM ordered_auth\n"
            f"WHERE prev_time IS NOT NULL\n  AND DATE_DIFF('minute', prev_time, event_time) <= {rule.window_minutes};"
        )

    if rule.rule_type == "threshold":
        return (
            header
            + "SELECT userIdentity.arn AS actor,\n"
            "       COUNT(*) AS total_events,\n"
            "       COUNT(DISTINCT eventName) AS distinct_apis,\n"
            "       MIN(eventTime) AS first_seen,\n"
            "       MAX(eventTime) AS last_seen\n"
            "FROM cloudtrail_logs\n"
            f"WHERE eventName IN ({in_list})\n"
            "  AND errorCode IS NULL\n"
            "GROUP BY userIdentity.arn\n"
            f"HAVING COUNT(DISTINCT eventName) >= {rule.threshold_count or 5};"
        )

    if rule.match.get("actor_type") == "Root":
        return (
            header
            + "SELECT eventTime, sourceIPAddress, eventSource, eventName, userAgent\n"
            "FROM cloudtrail_logs\n"
            "WHERE userIdentity.type = 'Root'\n"
            "ORDER BY eventTime DESC;"
        )

    table = "okta_system_logs" if rule.log_sources == ["okta"] else "cloudtrail_logs"
    col = "eventType" if table == "okta_system_logs" else "eventName"
    actor_col = "actor.alternateId" if table == "okta_system_logs" else "userIdentity.arn"
    return (
        header
        + f"SELECT eventTime, {actor_col} AS actor, {col}, sourceIPAddress\n"
        f"FROM {table}\n"
        f"WHERE {col} IN ({in_list})\n"
        "ORDER BY eventTime DESC;"
    )


def to_splunk_spl(rule: DetectionRule) -> str:
    activities = _collect_all_activities(rule)
    sources = " OR ".join(
        'sourcetype="aws:cloudtrail"' if s == "aws_cloudtrail" else 'sourcetype="OktaIM2:log"'
        for s in rule.log_sources
    )
    act_clause = (
        " (" + " OR ".join(f'eventName="{a}" OR eventType="{a}"' for a in activities) + ")"
        if activities
        else ""
    )
    comment = f"`comment(\"Starting-point SPL for {rule.id} — verify sourcetype & field aliases before deployment\")`\n"

    if rule.rule_type == "threshold":
        return (
            comment
            + f"({sources}){act_clause}\n"
            f"| bin _time span={rule.window_minutes}m\n"
            "| stats count dc(eventName) as distinct_apis values(eventName) as apis by _time, userIdentity.arn, src_ip\n"
            f"| where distinct_apis >= {rule.threshold_count or 5}"
        )

    if rule.rule_type == "sequence":
        return (
            comment
            + f"({sources}){act_clause}\n"
            "| rename actor.alternateId as actor_email\n"
            f"| transaction actor_email maxspan={rule.window_minutes}m\n"
            f"| where eventcount >= {sum(s.min_count for s in rule.steps)}"
        )

    if rule.match.get("actor_type") == "Root":
        return (
            comment
            + 'sourcetype="aws:cloudtrail" "userIdentity.type"="Root"\n'
            "| table _time, sourceIPAddress, eventSource, eventName, userAgent"
        )

    return (
        comment
        + f"({sources}){act_clause}\n"
        "| table _time, actor_email, userIdentity.arn, eventName, eventType, src_ip"
    )


def transpile_rule(rule: DetectionRule) -> dict[str, str]:
    return {
        "sigma": to_sigma_yaml(rule),
        "sql": to_cloudtrail_sql(rule),
        "spl": to_splunk_spl(rule),
    }
