import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.ingestion.normalizer import parse_log_payload
from app.services.blast_radius import compute_blast_radius


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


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


def test_blast_radius_reaches_crown_jewels(db_session: Session):
    result = compute_blast_radius(db_session, "alice.chen@acme.io")
    assert result["resolved_node_id"] == "user:alice.chen"
    assert result["score"] >= 80
    cj_ids = {cj["id"] for cj in result["reachable_crown_jewels"]}
    assert "res:prod-db-secrets" in cj_ids
    assert "res:prod-eks" in cj_ids
    assert len(result["paths"]) >= 2


def test_end_to_end_scenario_correlation_triage_and_containment(client: TestClient):
    # Replay Okta MFA Takeover scenario
    ingest = client.post("/api/v1/ingest/scenario/okta_mfa_takeover")
    assert ingest.status_code == 200
    data = ingest.json()
    assert data["events_ingested"] == 12
    assert data["alerts_created"] >= 5
    assert len(data["incidents_affected"]) == 1

    incident_id = data["incidents_affected"][0]

    # Inspect incident detail
    detail_resp = client.get(f"/api/v1/incidents/{incident_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["actor_id"] == "alice.chen@acme.io"
    assert detail["severity"] == "critical"
    assert detail["max_blast_radius"] >= 80
    assert len(detail["timeline_events"]) >= 5
    assert len(detail["blast_radius"]["reachable_crown_jewels"]) >= 2

    # Add analyst note and move to investigating
    patch_resp = client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "investigating", "note": "Confirmed push bombing via Slack with Alice."},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"

    # Execute simulated containment playbook
    pb_resp = client.post(
        "/api/v1/playbooks/execute",
        json={
            "incident_id": incident_id,
            "actor_id": "alice.chen@acme.io",
            "action_type": "attach_iam_deny_all",
            "executed_by": "analyst-alex",
        },
    )
    assert pb_resp.status_code == 200
    pb = pb_resp.json()
    assert pb["status"] == "simulated_success"
    assert "iam_policy_json" in pb["generated_artifacts"]
    assert "aws iam put-user-policy" in pb["generated_artifacts"]["cli_commands"][0]

    # Incident should transition to contained, identity quarantined, and alerts log the action
    after_detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    assert after_detail["status"] == "contained"
    assert after_detail["blast_radius"]["identity"]["quarantine_policy_attached"] is True
    assert all(len(a["actions_taken"]) == 1 for a in after_detail["alerts"])
    assert after_detail["alerts"][0]["actions_taken"][0]["action_type"] == "attach_iam_deny_all"
    assert after_detail["alerts"][0]["actions_taken"][0]["executed_by"] == "analyst-alex"

    alerts_feed = client.get("/api/v1/alerts?actor=alice.chen").json()
    assert len(alerts_feed) >= 5
    assert alerts_feed[0]["actions_taken"][0]["action_label"] == "Attach AWS IAM Deny-All Quarantine Policy"

    # Export Markdown report
    export_resp = client.get(f"/api/v1/incidents/{incident_id}/export?format=markdown")
    assert export_resp.status_code == 200
    assert "# AegisID Incident Report" in export_resp.text
    assert "AegisIDExplicitDenyQuarantine" not in export_resp.text or "Attach AWS IAM Deny-All" in export_resp.text


def test_rules_toggle_and_live_rule_tester(client: TestClient):
    rules_resp = client.get("/api/v1/rules")
    assert rules_resp.status_code == 200
    assert len(rules_resp.json()) == 10

    toggle_resp = client.patch("/api/v1/rules/ITDR-009/toggle", json={"enabled": False})
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["enabled"] is False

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


def test_file_upload_and_dashboard_summary(client: TestClient):
    payload = json.dumps(
        {
            "Records": [
                {
                    "eventID": "upload-trail-stop",
                    "eventTime": "2026-12-02T14:00:00Z",
                    "eventSource": "cloudtrail.amazonaws.com",
                    "eventName": "StopLogging",
                    "sourceIPAddress": "45.155.205.91",
                    "userIdentity": {
                        "type": "IAMUser",
                        "arn": "arn:aws:iam::123456789012:user/marcus.reed@acme.io",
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
    assert upload.json()["events_ingested"] == 1
    assert upload.json()["alerts_created"] == 1

    dash = client.get("/api/v1/dashboard/summary")
    assert dash.status_code == 200
    summary = dash.json()
    assert summary["kpis"]["total_alerts"] >= 1
    assert len(summary["mitre_coverage"]) >= 5
