import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.ingestion.normalizer import parse_log_payload
from app.services.blast_radius import compute_blast_radius


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert resp.json()["service"] == "Turnstile"


def test_parse_cloudtrail_records_and_ndjson():
    ct_wrapper = json.dumps(
        {
            "Records": [
                {
                    "eventID": "ct-1",
                    "eventTime": "2026-11-01T00:00:00Z",
                    "eventSource": "iam.amazonaws.com",
                    "eventName": "StopLogging",
                    "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::123:user/test"},
                }
            ]
        }
    )
    parsed = parse_log_payload(ct_wrapper)
    assert len(parsed) == 1
    assert parsed[0]["eventName"] == "StopLogging"

    ndjson = (
        '{"uuid":"ok-1","eventType":"user.session.start","published":"2026-11-01T00:00:00Z",'
        '"actor":{"alternateId":"alice.chen@acme.io"}}\n'
        '{"uuid":"ok-2","eventType":"user.session.end","published":"2026-11-01T01:00:00Z",'
        '"actor":{"alternateId":"alice.chen@acme.io"}}\n'
    )
    parsed_nd = parse_log_payload(ndjson)
    assert len(parsed_nd) == 2


def test_blast_radius_reaches_crown_jewels_and_unmapped_is_unknown(db_session: Session):
    result = compute_blast_radius(db_session, "alice.chen@acme.io")
    assert result["resolved_node_id"] == "user:alice.chen"
    assert result["is_known_identity"] is True
    assert result["score"] is not None and result["score"] >= 80
    cj_ids = {cj["id"] for cj in result["reachable_crown_jewels"]}
    assert "res:prod-db-secrets" in cj_ids
    assert "res:prod-eks" in cj_ids
    assert len(result["paths"]) >= 2

    # Invariant: Unmapped principals return None/unknown rather than a fake low score
    unknown = compute_blast_radius(db_session, "external-contractor@unmapped.example")
    assert unknown["is_known_identity"] is False
    assert unknown["score"] is None
    assert unknown["tier"] == "unknown"


def test_end_to_end_scenario_containment_and_lift_quarantine(client: TestClient):
    ingest = client.post("/api/v1/ingest/scenario/okta_mfa_takeover")
    assert ingest.status_code == 200
    data = ingest.json()
    assert data["events_ingested"] == 12
    assert data["alerts_created"] >= 5
    incident_id = data["incidents_affected"][0]

    detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    assert detail["actor_id"] == "alice.chen@acme.io"
    assert detail["severity"] == "critical"
    assert detail["max_blast_radius"] >= 80
    first_alert_id = detail["alerts"][0]["id"]

    # Add analyst note and move to investigating
    patch_resp = client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "investigating", "note": "Confirmed push bombing via Slack with Alice."},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"

    # Execute per-alert / incident simulated containment playbook
    pb_resp = client.post(
        "/api/v1/playbooks/execute",
        json={
            "incident_id": incident_id,
            "alert_id": first_alert_id,
            "actor_id": "alice.chen@acme.io",
            "action_type": "attach_iam_deny_all",
            "executed_by": "analyst-alex",
        },
    )
    assert pb_resp.status_code == 200
    pb = pb_resp.json()
    assert pb["status"] == "simulated_success"
    assert "TurnstileExplicitDenyQuarantine" in pb["generated_artifacts"]["cli_commands"][0]

    # Incident transitions to contained (never auto-resolved) and alerts log the action
    after_detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    assert after_detail["status"] == "contained"
    assert after_detail["blast_radius"]["identity"]["quarantine_policy_attached"] is True
    assert all(len(a["actions_taken"]) == 1 for a in after_detail["alerts"])

    # Lift Quarantine / Restore simulated access
    restore_resp = client.post(
        "/api/v1/playbooks/execute",
        json={
            "incident_id": incident_id,
            "actor_id": "alice.chen@acme.io",
            "action_type": "restore_identity_access",
            "executed_by": "analyst-alex",
        },
    )
    assert restore_resp.status_code == 200
    assert restore_resp.json()["status"] == "simulated_restore"

    restored_detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    assert restored_detail["status"] == "investigating"
    assert restored_detail["blast_radius"]["identity"]["quarantine_policy_attached"] is False
    assert all(len(a["actions_taken"]) == 2 for a in restored_detail["alerts"])
    assert restored_detail["alerts"][0]["actions_taken"][1]["is_restore"] is True

    # Export Markdown report
    export_resp = client.get(f"/api/v1/incidents/{incident_id}/export?format=markdown")
    assert export_resp.status_code == 200
    assert "# Turnstile Incident Report" in export_resp.text


def test_rules_siem_transpiler_blind_spots_and_live_tester(client: TestClient):
    rules_resp = client.get("/api/v1/rules")
    assert rules_resp.status_code == 200
    rules = rules_resp.json()
    assert len(rules) == 10
    for r in rules:
        assert "sigma" in r["transpiled_queries"]
        assert "sql" in r["transpiled_queries"]
        assert "spl" in r["transpiled_queries"]

    # Disabling a rule surfaces it dynamically in dashboard blind_spots
    toggle_resp = client.patch("/api/v1/rules/ITDR-009/toggle", json={"enabled": False})
    assert toggle_resp.status_code == 200
    dash = client.get("/api/v1/dashboard/summary").json()
    assert any("ITDR-009" in bs["area"] for bs in dash["blind_spots"])
    assert len(dash["invariants"]) == 3

    # Re-enable
    client.patch("/api/v1/rules/ITDR-009/toggle", json={"enabled": True})

    # Live test ITDR-009 against a Root ConsoleLogin event
    test_resp = client.post(
        "/api/v1/rules/ITDR-009/test",
        json={
            "events": [
                {
                    "eventID": "live-test-root",
                    "eventTime": "2026-12-01T15:00:00Z",
                    "eventSource": "signin.amazonaws.com",
                    "eventName": "ConsoleLogin",
                    "sourceIPAddress": "203.0.113.88",
                    "userIdentity": {"type": "Root", "arn": "arn:aws:iam::123456789012:root"},
                }
            ]
        },
    )
    assert test_resp.status_code == 200
    assert test_resp.json()["triggered"] is True


def test_unmapped_actor_upload_marks_unknown_exposure(client: TestClient):
    payload = json.dumps(
        {
            "Records": [
                {
                    "eventID": "upload-unmapped-stop",
                    "eventTime": "2026-12-02T14:00:00Z",
                    "eventSource": "cloudtrail.amazonaws.com",
                    "eventName": "StopLogging",
                    "sourceIPAddress": "45.155.205.91",
                    "userIdentity": {
                        "type": "IAMUser",
                        "arn": "arn:aws:iam::123456789012:user/ghost-contractor@external.example",
                    },
                    "requestParameters": {"name": "org-master-trail"},
                }
            ]
        }
    ).encode("utf-8")

    upload = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("cloudtrail.json", payload, "application/json")},
    )
    assert upload.status_code == 200
    assert upload.json()["alerts_created"] == 1

    alerts = client.get("/api/v1/alerts?actor=ghost-contractor").json()
    assert len(alerts) == 1
    assert alerts[0]["blast_radius_score"] is None
    assert alerts[0]["blast_radius_tier"] == "unknown"
