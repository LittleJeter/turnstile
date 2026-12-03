import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Incident, PlaybookExecution
from app.services.blast_radius import resolve_identity_node

PLAYBOOK_CATALOG: dict[str, dict[str, str]] = {
    "revoke_okta_sessions": {
        "label": "Revoke Okta Sessions & Suspend User",
        "description": "Terminates all active Okta SSO sessions, clears OAuth refresh tokens, and suspends the user.",
        "provider": "okta",
    },
    "attach_iam_deny_all": {
        "label": "Attach AWS IAM Deny-All Quarantine Policy",
        "description": "Applies an explicit Effect:Deny inline IAM policy blocking all AWS API actions immediately.",
        "provider": "aws",
    },
    "disable_iam_access_keys": {
        "label": "Deactivate Compromised IAM Access Keys",
        "description": "Sets all active long-lived AKIA* access keys for the principal to Inactive.",
        "provider": "aws",
    },
    "revoke_role_sessions": {
        "label": "Revoke Active AWS STS Role Sessions",
        "description": "Injects an aws:TokenIssueTime inline deny policy invalidating all previously issued STS tokens.",
        "provider": "aws",
    },
}


def execute_playbook(
    db: Session,
    *,
    action_type: str,
    actor_id: str,
    incident_id: int | None = None,
    executed_by: str = "soc-analyst",
) -> PlaybookExecution:
    if action_type not in PLAYBOOK_CATALOG:
        raise ValueError(f"Unsupported containment playbook: {action_type}")

    now = datetime.now(UTC)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    node = resolve_identity_node(db, actor_id)
    target_email = (node.email if node and node.email else actor_id)
    target_user = target_email.split("@")[0] if "@" in target_email else target_email
    meta = PLAYBOOK_CATALOG[action_type]

    artifacts: dict[str, Any] = {"mode": "simulated_dry_run", "timestamp": now_iso}
    summary = ""

    if action_type == "revoke_okta_sessions":
        okta_uid = f"00u_{target_user}"
        if node:
            node.is_suspended = True
            node.sessions_revoked_at = now
        summary = (
            f"[SIMULATED] Cleared active Okta SSO sessions & suspended {target_email}. "
            f"Identity state updated to Suspended."
        )
        artifacts["cli_commands"] = [
            f'curl -X DELETE "https://acme.okta.com/api/v1/users/{okta_uid}/sessions?oauthTokens=true" '
            '-H "Authorization: SSWS $OKTA_API_TOKEN"',
            f'curl -X POST "https://acme.okta.com/api/v1/users/{okta_uid}/lifecycle/suspend" '
            '-H "Authorization: SSWS $OKTA_API_TOKEN"',
        ]

    elif action_type == "attach_iam_deny_all":
        deny_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AegisIDExplicitDenyQuarantine",
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                }
            ],
        }
        if node:
            node.quarantine_policy_attached = True
        summary = (
            f"[SIMULATED] Attached AegisIDExplicitDenyQuarantine inline policy to {target_email}. "
            f"All AWS API calls are now explicitly denied."
        )
        artifacts["iam_policy_json"] = deny_policy
        artifacts["cli_commands"] = [
            f"aws iam put-user-policy --user-name {target_email} "
            f"--policy-name AegisIDExplicitDenyQuarantine "
            f"--policy-document '{json.dumps(deny_policy)}'"
        ]

    elif action_type == "disable_iam_access_keys":
        disabled_keys: list[str] = []
        if node and node.active_access_keys:
            updated_keys = []
            for key_obj in node.active_access_keys:
                key_copy = dict(key_obj)
                if key_copy.get("status") == "Active":
                    key_copy["status"] = "Inactive"
                    disabled_keys.append(str(key_copy.get("access_key_id")))
                updated_keys.append(key_copy)
            node.active_access_keys = updated_keys
        if not disabled_keys:
            disabled_keys = ["AKIAIOSFODNN7ROGUE01"]
        summary = (
            f"[SIMULATED] Deactivated {len(disabled_keys)} IAM access key(s) "
            f"({', '.join(disabled_keys)}) for {target_email}."
        )
        artifacts["disabled_keys"] = disabled_keys
        artifacts["cli_commands"] = [
            f"aws iam update-access-key --user-name {target_email} "
            f"--access-key-id {k} --status Inactive"
            for k in disabled_keys
        ]

    elif action_type == "revoke_role_sessions":
        role_name = "PlatformDeployRole"
        if node and node.arn and "assumed-role/" in node.arn:
            role_name = node.arn.split("assumed-role/")[1].split("/")[0]
        revoke_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AegisIDRevokeOlderSessions",
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"DateLessThan": {"aws:TokenIssueTime": now_iso}},
                }
            ],
        }
        if node:
            node.sessions_revoked_at = now
            node.quarantine_policy_attached = True
        summary = (
            f"[SIMULATED] Injected aws:TokenIssueTime ({now_iso}) revocation policy onto "
            f"AWS Role {role_name}, invalidating all active STS sessions."
        )
        artifacts["iam_policy_json"] = revoke_policy
        artifacts["cli_commands"] = [
            f"aws iam put-role-policy --role-name {role_name} "
            f"--policy-name AWSRevokeOlderSessions "
            f"--policy-document '{json.dumps(revoke_policy)}'"
        ]

    if incident_id is not None:
        inc = db.get(Incident, incident_id)
        if inc and inc.status in {"open", "investigating"}:
            inc.status = "contained"

    execution = PlaybookExecution(
        incident_id=incident_id,
        actor_id=target_email,
        action_type=action_type,
        action_label=meta["label"],
        status="simulated_success",
        parameters={"target_actor": target_email, "node_id": node.id if node else None},
        summary=summary,
        generated_artifacts=artifacts,
        executed_by=executed_by,
        executed_at=now,
    )
    db.add(execution)
    db.flush()

    # Log the containment / session-clearing action directly onto the associated Alert(s)
    if incident_id is not None:
        alert_stmt = select(Alert).where(Alert.incident_id == incident_id)
    else:
        alert_stmt = select(Alert).where(Alert.actor_id == target_email.lower())

    action_entry = {
        "execution_id": execution.id,
        "action_type": action_type,
        "action_label": meta["label"],
        "summary": summary,
        "executed_by": executed_by,
        "executed_at": now_iso,
    }
    for alert in db.scalars(alert_stmt).all():
        alert.actions_taken = [*(alert.actions_taken or []), action_entry]

    db.commit()
    db.refresh(execution)
    return execution
