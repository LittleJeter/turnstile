import hashlib
import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.engine.schema import DetectionRule


@dataclass
class RuleMatch:
    rule: DetectionRule
    dedupe_key: str
    actor_id: str
    summary: str
    matched_event_ids: list[str]
    source_types: list[str]
    event_time: datetime
    evidence: dict[str, Any] = field(default_factory=dict)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _get_field(event: dict[str, Any], path: str) -> Any:
    """Resolve top-level or dot-separated nested field inside normalized event or raw_event."""
    if path in event:
        return event[path]
    parts = path.split(".")
    cur: Any = event
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _matches_predicate(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        for op, target in expected.items():
            if op == "eq":
                if actual != target:
                    return False
            elif op == "ne":
                if actual == target:
                    return False
            elif op == "in":
                if actual not in target:
                    return False
            elif op == "not_in":
                if actual in target:
                    return False
            elif op == "contains":
                if actual is None:
                    return False
                haystack = str(actual).lower()
                if isinstance(target, list):
                    if not any(str(t).lower() in haystack for t in target):
                        return False
                elif str(target).lower() not in haystack:
                    return False
            elif op == "regex":
                if actual is None or re.search(str(target), str(actual), re.IGNORECASE) is None:
                    return False
            elif op == "exists":
                exists = actual is not None and actual != ""
                if exists != bool(target):
                    return False
            else:
                raise ValueError(f"Unsupported predicate operator: {op}")
        return True

    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def event_matches(
    event: dict[str, Any],
    match_spec: dict[str, Any],
    any_of: list[dict[str, Any]] | None = None,
) -> bool:
    for key, expected in match_spec.items():
        if key == "_cross_user_target" and expected is True:
            # True when actor creates a key/credential for a different user or via AssumedRole/Root
            target_user = str(
                _get_field(event, "raw_event.requestParameters.userName")
                or event.get("target_resource")
                or ""
            ).lower()
            actor_id = str(event.get("actor_id") or "").lower()
            actor_email = str(event.get("actor_email") or "").lower()
            actor_type = str(event.get("actor_type") or "")
            if actor_type in {"AssumedRole", "Root"}:
                continue
            if not target_user or target_user in {actor_id, actor_email} or actor_id.endswith(
                f"/{target_user}"
            ):
                return False
            continue

        actual = _get_field(event, key)
        if not _matches_predicate(actual, expected):
            return False

    if any_of:
        return any(event_matches(event, branch, None) for branch in any_of)
    return True


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _actor_key(event: dict[str, Any], group_by: str) -> str:
    val = _get_field(event, group_by)
    if val:
        return str(val).lower()
    return str(event.get("actor_email") or event.get("actor_id") or "unknown").lower()


def _make_dedupe_key(rule_id: str, actor: str, event_ids: list[str]) -> str:
    payload = f"{rule_id}|{actor}|{'|'.join(sorted(event_ids))}".encode()
    return f"{rule_id}-{hashlib.sha256(payload).hexdigest()[:20]}"


def _eval_event_match(rule: DetectionRule, events: list[dict[str, Any]]) -> list[RuleMatch]:
    matches: list[RuleMatch] = []
    for ev in events:
        if ev.get("source_type") not in rule.log_sources:
            continue
        if event_matches(ev, rule.match, rule.any_of):
            actor = _actor_key(ev, rule.group_by)
            ev_id = str(ev["event_uid"])
            target = ev.get("target_resource") or "cloud resource"
            matches.append(
                RuleMatch(
                    rule=rule,
                    dedupe_key=_make_dedupe_key(rule.id, actor, [ev_id]),
                    actor_id=actor,
                    summary=(
                        f"{rule.name}: {actor} executed {ev['activity_name']} "
                        f"targeting {target} from {ev.get('src_ip') or 'unknown IP'}."
                    ),
                    matched_event_ids=[ev_id],
                    source_types=[str(ev["source_type"])],
                    event_time=_as_utc(ev["event_time"]),
                    evidence={
                        "activity": ev["activity_name"],
                        "target": target,
                        "src_ip": ev.get("src_ip"),
                        "actor_type": ev.get("actor_type"),
                    },
                )
            )
    return matches


def _eval_threshold(rule: DetectionRule, events: list[dict[str, Any]]) -> list[RuleMatch]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("source_type") not in rule.log_sources:
            continue
        if event_matches(ev, rule.match, rule.any_of):
            grouped[_actor_key(ev, rule.group_by)].append(ev)

    matches: list[RuleMatch] = []
    window = timedelta(minutes=rule.window_minutes)
    threshold = rule.threshold_count or 5

    for actor, actor_events in grouped.items():
        actor_events.sort(key=lambda e: _as_utc(e["event_time"]))
        n = len(actor_events)
        idx = 0
        while idx < n:
            start_t = _as_utc(actor_events[idx]["event_time"])
            window_evs = [
                e for e in actor_events[idx:] if _as_utc(e["event_time"]) - start_t <= window
            ]
            if rule.distinct_field:
                count_val = len(
                    {
                        str(_get_field(e, rule.distinct_field))
                        for e in window_evs
                        if _get_field(e, rule.distinct_field) is not None
                    }
                )
            else:
                count_val = len(window_evs)

            if count_val >= threshold:
                ev_ids = [str(e["event_uid"]) for e in window_evs]
                activities = sorted({str(e["activity_name"]) for e in window_evs})
                sources = sorted({str(e["source_type"]) for e in window_evs})
                matches.append(
                    RuleMatch(
                        rule=rule,
                        dedupe_key=_make_dedupe_key(rule.id, actor, ev_ids),
                        actor_id=actor,
                        summary=(
                            f"{rule.name}: {actor} triggered {len(window_evs)} matching events "
                            f"({count_val} {'distinct ' + rule.distinct_field if rule.distinct_field else 'total'}) "
                            f"within {rule.window_minutes}m."
                        ),
                        matched_event_ids=ev_ids,
                        source_types=sources,
                        event_time=_as_utc(window_evs[-1]["event_time"]),
                        evidence={
                            "event_count": len(window_evs),
                            "metric_value": count_val,
                            "window_minutes": rule.window_minutes,
                            "activities": activities,
                            "src_ip": window_evs[-1].get("src_ip"),
                        },
                    )
                )
                # Advance past matched burst to prevent overlapping duplicate alerts
                idx += len(window_evs)
            else:
                idx += 1
    return matches


def _eval_sequence(rule: DetectionRule, events: list[dict[str, Any]]) -> list[RuleMatch]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("source_type") in rule.log_sources:
            grouped[_actor_key(ev, rule.group_by)].append(ev)

    matches: list[RuleMatch] = []
    window = timedelta(minutes=rule.window_minutes)

    for actor, actor_events in grouped.items():
        actor_events.sort(key=lambda e: _as_utc(e["event_time"]))
        first_step = rule.steps[0]

        consumed_indices: set[int] = set()
        for start_idx, ev in enumerate(actor_events):
            if start_idx in consumed_indices:
                continue
            if not event_matches(ev, first_step.match, first_step.any_of):
                continue

            start_time = _as_utc(ev["event_time"])
            step_buckets: list[list[tuple[int, dict[str, Any]]]] = [[] for _ in rule.steps]
            step_idx = 0
            cursor_time = start_time

            for i in range(start_idx, len(actor_events)):
                cand = actor_events[i]
                cand_time = _as_utc(cand["event_time"])
                if cand_time - start_time > window:
                    break
                if cand_time < cursor_time:
                    continue

                cur_step = rule.steps[step_idx]
                if event_matches(cand, cur_step.match, cur_step.any_of):
                    step_buckets[step_idx].append((i, cand))
                    if len(step_buckets[step_idx]) >= cur_step.min_count:
                        if step_idx + 1 < len(rule.steps):
                            # Check if the next step matches subsequent events; keep accumulating
                            # current step if next event still matches current step and not next
                            next_step = rule.steps[step_idx + 1]
                            if i + 1 < len(actor_events) and event_matches(
                                actor_events[i + 1], next_step.match, next_step.any_of
                            ):
                                step_idx += 1
                                cursor_time = cand_time
                            elif step_idx + 1 < len(rule.steps):
                                # Advance once minimum count met and current step doesn't match next
                                if i + 1 < len(actor_events) and not event_matches(
                                    actor_events[i + 1], cur_step.match, cur_step.any_of
                                ):
                                    step_idx += 1
                                    cursor_time = cand_time
                        else:
                            # Final step satisfied!
                            break
                elif (
                    len(step_buckets[step_idx]) >= cur_step.min_count
                    and step_idx + 1 < len(rule.steps)
                ):
                    next_step = rule.steps[step_idx + 1]
                    if event_matches(cand, next_step.match, next_step.any_of):
                        step_idx += 1
                        step_buckets[step_idx].append((i, cand))
                        cursor_time = cand_time
                        if (
                            step_idx == len(rule.steps) - 1
                            and len(step_buckets[step_idx]) >= next_step.min_count
                        ):
                            break

            if all(
                len(step_buckets[idx]) >= rule.steps[idx].min_count
                for idx in range(len(rule.steps))
            ):
                matched_pairs = [pair for bucket in step_buckets for pair in bucket]
                for idx_used, _ in matched_pairs:
                    consumed_indices.add(idx_used)
                matched_evs = [e for _, e in matched_pairs]
                ev_ids = [str(e["event_uid"]) for e in matched_evs]
                sources = sorted({str(e["source_type"]) for e in matched_evs})
                step_summary = " → ".join(
                    f"{rule.steps[idx].name} ({len(step_buckets[idx])})"
                    for idx in range(len(rule.steps))
                )
                matches.append(
                    RuleMatch(
                        rule=rule,
                        dedupe_key=_make_dedupe_key(rule.id, actor, ev_ids),
                        actor_id=actor,
                        summary=(
                            f"{rule.name}: {actor} matched sequence [{step_summary}] "
                            f"within {rule.window_minutes}m."
                        ),
                        matched_event_ids=ev_ids,
                        source_types=sources,
                        event_time=_as_utc(matched_evs[-1]["event_time"]),
                        evidence={
                            "steps": {
                                rule.steps[idx].name: len(step_buckets[idx])
                                for idx in range(len(rule.steps))
                            },
                            "src_ips": sorted(
                                {str(e["src_ip"]) for e in matched_evs if e.get("src_ip")}
                            ),
                        },
                    )
                )
    return matches


def _eval_geo_velocity(rule: DetectionRule, events: list[dict[str, Any]]) -> list[RuleMatch]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("source_type") not in rule.log_sources:
            continue
        if ev.get("geo_lat") is None or ev.get("geo_lon") is None:
            continue
        if rule.match or rule.any_of:
            if not event_matches(ev, rule.match, rule.any_of):
                continue
        grouped[_actor_key(ev, rule.group_by)].append(ev)

    matches: list[RuleMatch] = []
    window = timedelta(minutes=rule.window_minutes)

    for actor, actor_events in grouped.items():
        actor_events.sort(key=lambda e: _as_utc(e["event_time"]))
        for prev, curr in zip(actor_events, actor_events[1:], strict=False):
            t1, t2 = _as_utc(prev["event_time"]), _as_utc(curr["event_time"])
            elapsed = t2 - t1
            if elapsed > window or elapsed < timedelta(seconds=0):
                continue

            dist_km = haversine_km(
                float(prev["geo_lat"]),
                float(prev["geo_lon"]),
                float(curr["geo_lat"]),
                float(curr["geo_lon"]),
            )
            if dist_km < rule.min_distance_km:
                continue

            elapsed_hours = max(elapsed.total_seconds() / 3600.0, 1.0 / 3600.0)
            velocity_kmh = dist_km / elapsed_hours
            if velocity_kmh > rule.max_kmh:
                ev_ids = [str(prev["event_uid"]), str(curr["event_uid"])]
                sources = sorted({str(prev["source_type"]), str(curr["source_type"])})
                origin = f"{prev.get('geo_city') or 'Unknown'}, {prev.get('geo_country') or '?'}"
                dest = f"{curr.get('geo_city') or 'Unknown'}, {curr.get('geo_country') or '?'}"
                matches.append(
                    RuleMatch(
                        rule=rule,
                        dedupe_key=_make_dedupe_key(rule.id, actor, ev_ids),
                        actor_id=actor,
                        summary=(
                            f"{rule.name}: {actor} authenticated from {origin} then {dest} "
                            f"({dist_km:.0f} km in {elapsed.total_seconds() / 60:.1f} min, "
                            f"{velocity_kmh:,.0f} km/h)."
                        ),
                        matched_event_ids=ev_ids,
                        source_types=sources,
                        event_time=t2,
                        evidence={
                            "origin": origin,
                            "origin_ip": prev.get("src_ip"),
                            "destination": dest,
                            "destination_ip": curr.get("src_ip"),
                            "distance_km": round(dist_km, 1),
                            "elapsed_minutes": round(elapsed.total_seconds() / 60.0, 1),
                            "velocity_kmh": round(velocity_kmh, 1),
                        },
                    )
                )
    return matches


def evaluate_rule(rule: DetectionRule, events: list[dict[str, Any]]) -> list[RuleMatch]:
    if rule.rule_type == "event_match":
        return _eval_event_match(rule, events)
    if rule.rule_type == "threshold":
        return _eval_threshold(rule, events)
    if rule.rule_type == "sequence":
        return _eval_sequence(rule, events)
    if rule.rule_type == "geo_velocity":
        return _eval_geo_velocity(rule, events)
    raise ValueError(f"Unsupported rule_type: {rule.rule_type}")


def evaluate_rules(
    rules: list[DetectionRule],
    events: list[dict[str, Any]],
    disabled_ids: set[str] | None = None,
) -> list[RuleMatch]:
    disabled = disabled_ids or set()
    all_matches: list[RuleMatch] = []
    for rule in rules:
        if not rule.enabled or rule.id in disabled:
            continue
        all_matches.extend(evaluate_rule(rule, events))
    return all_matches
