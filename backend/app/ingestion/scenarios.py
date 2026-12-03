from datetime import UTC, datetime, timedelta
from typing import Any


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _okta_event(
    *,
    uuid: str,
    event_type: str,
    published: datetime,
    actor_email: str,
    actor_name: str,
    ip: str,
    country: str,
    city: str,
    lat: float,
    lon: float,
    result: str = "SUCCESS",
    reason: str | None = None,
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    target: list[dict[str, Any]] | None = None,
    debug_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "uuid": uuid,
        "eventType": event_type,
        "published": _iso(published),
        "actor": {
            "id": f"00u_{actor_email.split('@')[0]}",
            "type": "User",
            "alternateId": actor_email,
            "displayName": actor_name,
        },
        "client": {
            "ipAddress": ip,
            "userAgent": {"rawUserAgent": user_agent},
            "geographicalContext": {
                "country": country,
                "city": city,
                "geolocation": {"lat": lat, "lon": lon},
            },
        },
        "outcome": {"result": result, "reason": reason},
        "target": target or [],
        "debugContext": debug_context or {},
    }


def _ct_event(
    *,
    event_id: str,
    event_name: str,
    event_source: str,
    event_time: datetime,
    user_identity: dict[str, Any],
    source_ip: str,
    user_agent: str = "aws-cli/2.17.0 Python/3.12.4 Linux/6.8.0",
    request_params: dict[str, Any] | None = None,
    response_elements: dict[str, Any] | None = None,
    error_code: str | None = None,
    region: str = "us-east-1",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "eventVersion": "1.09",
        "eventID": event_id,
        "eventTime": _iso(event_time),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "userIdentity": user_identity,
        "requestParameters": request_params or {},
        "responseElements": response_elements or {},
    }
    if error_code:
        payload["errorCode"] = error_code
    return payload


def build_okta_mfa_takeover_scenario(base_time: datetime | None = None) -> list[dict[str, Any]]:
    """
    Scenario 1: Okta MFA Fatigue + Impossible Travel -> MFA Reset -> AWS SAML AssumeRole
    -> Cross-User Access Key Creation & AdministratorAccess Escalation.
    """
    t0 = (base_time or datetime.now(UTC)) - timedelta(hours=3)
    alice = "alice.chen@acme.io"
    alice_name = "Alice Chen"
    role_identity = {
        "type": "AssumedRole",
        "principalId": "AROAXYZ123456:alice.chen@acme.io",
        "arn": "arn:aws:sts::123456789012:assumed-role/PlatformDeployRole/alice.chen@acme.io",
        "accountId": "123456789012",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "userName": "PlatformDeployRole",
                "arn": "arn:aws:iam::123456789012:role/PlatformDeployRole",
            }
        },
    }

    events: list[dict[str, Any]] = [
        # Legitimate login from New York
        _okta_event(
            uuid="sc1-okta-01",
            event_type="user.session.start",
            published=t0,
            actor_email=alice,
            actor_name=alice_name,
            ip="198.51.100.14",
            country="US",
            city="New York",
            lat=40.7128,
            lon=-74.0060,
        ),
    ]

    # 14 minutes later: MFA push bombing from Frankfurt, Germany (impossible travel!)
    for i in range(5):
        events.append(
            _okta_event(
                uuid=f"sc1-okta-mfa-deny-{i + 1}",
                event_type="user.authentication.auth_via_mfa",
                published=t0 + timedelta(minutes=14, seconds=i * 25),
                actor_email=alice,
                actor_name=alice_name,
                ip="185.220.101.42",
                country="DE",
                city="Frankfurt",
                lat=50.1109,
                lon=8.6821,
                result="FAILURE",
                reason="USER_REJECTED_PUSH",
                user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0",
            )
        )

    # Victim fatigued & approves MFA push; attacker establishes session
    events.extend(
        [
            _okta_event(
                uuid="sc1-okta-mfa-approve",
                event_type="user.authentication.auth_via_mfa",
                published=t0 + timedelta(minutes=16, seconds=30),
                actor_email=alice,
                actor_name=alice_name,
                ip="185.220.101.42",
                country="DE",
                city="Frankfurt",
                lat=50.1109,
                lon=8.6821,
                result="SUCCESS",
                user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0",
            ),
            _okta_event(
                uuid="sc1-okta-session-de",
                event_type="user.session.start",
                published=t0 + timedelta(minutes=16, seconds=35),
                actor_email=alice,
                actor_name=alice_name,
                ip="185.220.101.42",
                country="DE",
                city="Frankfurt",
                lat=50.1109,
                lon=8.6821,
                result="SUCCESS",
                user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0",
            ),
            # Attacker resets MFA factors to enroll rogue device
            _okta_event(
                uuid="sc1-okta-mfa-reset",
                event_type="user.mfa.factor.reset_all",
                published=t0 + timedelta(minutes=18),
                actor_email=alice,
                actor_name=alice_name,
                ip="185.220.101.42",
                country="DE",
                city="Frankfurt",
                lat=50.1109,
                lon=8.6821,
                target=[{"id": "00u_alice.chen", "type": "User", "alternateId": alice}],
            ),
            # Cross-source pivot: Attacker uses Okta SAML federation to assume AWS PlatformDeployRole
            _ct_event(
                event_id="sc1-ct-assume-role",
                event_name="AssumeRoleWithSAML",
                event_source="sts.amazonaws.com",
                event_time=t0 + timedelta(minutes=21),
                user_identity=role_identity,
                source_ip="185.220.101.42",
                request_params={
                    "roleArn": "arn:aws:iam::123456789012:role/PlatformDeployRole",
                    "principalArn": "arn:aws:iam::123456789012:saml-provider/OktaSAML",
                },
            ),
            # Persistence: Creates long-lived access key for another user (svc-backup)
            _ct_event(
                event_id="sc1-ct-create-key",
                event_name="CreateAccessKey",
                event_source="iam.amazonaws.com",
                event_time=t0 + timedelta(minutes=24),
                user_identity=role_identity,
                source_ip="185.220.101.42",
                request_params={"userName": "svc-backup"},
                response_elements={
                    "accessKey": {
                        "userName": "svc-backup",
                        "accessKeyId": "AKIAIOSFODNN7ROGUE01",
                        "status": "Active",
                    }
                },
            ),
            # Privilege escalation: Attaches AdministratorAccess policy
            _ct_event(
                event_id="sc1-ct-attach-admin",
                event_name="AttachUserPolicy",
                event_source="iam.amazonaws.com",
                event_time=t0 + timedelta(minutes=26),
                user_identity=role_identity,
                source_ip="185.220.101.42",
                request_params={
                    "userName": "svc-backup",
                    "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                },
            ),
        ]
    )
    return events


def build_leaked_key_exfil_scenario(base_time: datetime | None = None) -> list[dict[str, Any]]:
    """
    Scenario 2: Leaked IAM Access Key -> Rapid Cloud Secrets & Identity Enumeration Burst
    -> CloudTrail Logging Disabled (Defense Evasion).
    """
    t0 = (base_time or datetime.now(UTC)) - timedelta(hours=2)
    marcus_identity = {
        "type": "IAMUser",
        "principalId": "AIDAXYZ987654",
        "arn": "arn:aws:iam::123456789012:user/marcus.reed@acme.io",
        "accountId": "123456789012",
        "accessKeyId": "AKIA4928MARCUSKEY01",
        "userName": "marcus.reed@acme.io",
    }
    attacker_ip = "45.155.205.91"
    ua = "Boto3/1.34.120 Python/3.11.8 Linux/5.15.0 Botocore/1.34.120"

    recon_calls = [
        ("sc2-ct-01", "GetCallerIdentity", "sts.amazonaws.com", {}),
        ("sc2-ct-02", "ListUsers", "iam.amazonaws.com", {}),
        ("sc2-ct-03", "ListRoles", "iam.amazonaws.com", {}),
        ("sc2-ct-04", "ListSecrets", "secretsmanager.amazonaws.com", {}),
        ("sc2-ct-05", "GetSecretValue", "secretsmanager.amazonaws.com", {"secretId": "prod/db-master"}),
        ("sc2-ct-06", "GetSecretValue", "secretsmanager.amazonaws.com", {"secretId": "prod/stripe-api"}),
        ("sc2-ct-07", "ListAccessKeys", "iam.amazonaws.com", {"userName": "svc-backup"}),
    ]

    events = [
        _ct_event(
            event_id=eid,
            event_name=ename,
            event_source=esrc,
            event_time=t0 + timedelta(seconds=idx * 18),
            user_identity=marcus_identity,
            source_ip=attacker_ip,
            user_agent=ua,
            request_params=params,
        )
        for idx, (eid, ename, esrc, params) in enumerate(recon_calls)
    ]

    # Defense evasion: attempt to blind CloudTrail
    events.append(
        _ct_event(
            event_id="sc2-ct-stop-trail",
            event_name="StopLogging",
            event_source="cloudtrail.amazonaws.com",
            event_time=t0 + timedelta(minutes=3),
            user_identity=marcus_identity,
            source_ip=attacker_ip,
            user_agent=ua,
            request_params={"name": "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-master-trail"},
        )
    )
    return events


def build_federated_backdoor_scenario(base_time: datetime | None = None) -> list[dict[str, Any]]:
    """
    Scenario 3: Okta SUPER_ADMIN Grant + AWS OIDC Federated Backdoor & Role Trust Policy Tampering
    + Separate AWS Root Account Console Activity.
    """
    t0 = (base_time or datetime.now(UTC)) - timedelta(hours=1)
    priya = "priya.nair@acme.io"
    priya_aws = {
        "type": "AssumedRole",
        "principalId": "AROAXYZ555555:priya.nair@acme.io",
        "arn": "arn:aws:sts::123456789012:assumed-role/SecurityAdminRole/priya.nair@acme.io",
        "accountId": "123456789012",
    }
    root_aws = {
        "type": "Root",
        "principalId": "123456789012",
        "arn": "arn:aws:iam::123456789012:root",
        "accountId": "123456789012",
    }

    return [
        _okta_event(
            uuid="sc3-okta-superadmin",
            event_type="user.account.privilege.grant",
            published=t0,
            actor_email=priya,
            actor_name="Priya Nair",
            ip="91.240.118.172",
            country="NL",
            city="Amsterdam",
            lat=52.3676,
            lon=4.9041,
            target=[
                {"id": "00u_contractor", "type": "User", "alternateId": "temp-contractor@acme.io"},
                {"id": "SUPER_ADMIN", "type": "Role", "displayName": "Super Organization Administrator"},
            ],
            debug_context={"debugData": {"privilegeGranted": "SUPER_ADMIN"}},
        ),
        _ct_event(
            event_id="sc3-ct-oidc-backdoor",
            event_name="CreateOpenIDConnectProvider",
            event_source="iam.amazonaws.com",
            event_time=t0 + timedelta(minutes=5),
            user_identity=priya_aws,
            source_ip="91.240.118.172",
            request_params={
                "url": "https://rogue-idp.external-attacker.example",
                "clientIDList": ["sts.amazonaws.com"],
            },
        ),
        _ct_event(
            event_id="sc3-ct-trust-tamper",
            event_name="UpdateAssumeRolePolicy",
            event_source="iam.amazonaws.com",
            event_time=t0 + timedelta(minutes=7),
            user_identity=priya_aws,
            source_ip="91.240.118.172",
            request_params={
                "roleName": "ProductionDataLakeAdmin",
                "policyDocument": (
                    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
                    '"Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}'
                ),
            },
        ),
        _ct_event(
            event_id="sc3-ct-root-login",
            event_name="ConsoleLogin",
            event_source="signin.amazonaws.com",
            event_time=t0 + timedelta(minutes=12),
            user_identity=root_aws,
            source_ip="203.0.113.88",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0",
            response_elements={"ConsoleLogin": "Success"},
        ),
    ]


def build_benign_baseline_scenario(base_time: datetime | None = None) -> list[dict[str, Any]]:
    """
    Benign corporate telemetry (should trigger ZERO alerts — validates false-positive hygiene).
    """
    t0 = (base_time or datetime.now(UTC)) - timedelta(hours=4)
    david = "david.kim@acme.io"
    david_aws = {
        "type": "AssumedRole",
        "principalId": "AROAXYZ222222:david.kim@acme.io",
        "arn": "arn:aws:sts::123456789012:assumed-role/ReadOnlyEngineerRole/david.kim@acme.io",
        "accountId": "123456789012",
    }
    return [
        _okta_event(
            uuid="benign-okta-01",
            event_type="user.authentication.auth_via_mfa",
            published=t0,
            actor_email=david,
            actor_name="David Kim",
            ip="198.51.100.25",
            country="US",
            city="San Francisco",
            lat=37.7749,
            lon=-122.4194,
            result="SUCCESS",
        ),
        _okta_event(
            uuid="benign-okta-02",
            event_type="user.session.start",
            published=t0 + timedelta(seconds=5),
            actor_email=david,
            actor_name="David Kim",
            ip="198.51.100.25",
            country="US",
            city="San Francisco",
            lat=37.7749,
            lon=-122.4194,
            result="SUCCESS",
        ),
        _ct_event(
            event_id="benign-ct-01",
            event_name="DescribeInstances",
            event_source="ec2.amazonaws.com",
            event_time=t0 + timedelta(minutes=10),
            user_identity=david_aws,
            source_ip="198.51.100.25",
        ),
        _ct_event(
            event_id="benign-ct-02",
            event_name="ListBuckets",
            event_source="s3.amazonaws.com",
            event_time=t0 + timedelta(minutes=12),
            user_identity=david_aws,
            source_ip="198.51.100.25",
        ),
        _ct_event(
            event_id="benign-ct-03",
            event_name="GetObject",
            event_source="s3.amazonaws.com",
            event_time=t0 + timedelta(minutes=15),
            user_identity=david_aws,
            source_ip="198.51.100.25",
            request_params={"bucketName": "acme-dev-artifacts"},
        ),
    ]


SCENARIOS: dict[str, dict[str, Any]] = {
    "okta_mfa_takeover": {
        "id": "okta_mfa_takeover",
        "name": "Okta MFA Fatigue → AWS Admin Takeover",
        "description": (
            "Simulates impossible travel + MFA push bombing against alice.chen@acme.io, "
            "MFA factor reset, SAML federation into AWS PlatformDeployRole, rogue access key "
            "creation, and AdministratorAccess privilege escalation."
        ),
        "expected_rules": ["ITDR-001", "ITDR-002", "ITDR-003", "ITDR-004", "ITDR-007"],
        "builder": build_okta_mfa_takeover_scenario,
    },
    "leaked_key_exfil": {
        "id": "leaked_key_exfil",
        "name": "Leaked IAM Key → Secret Exfil & Trail Tampering",
        "description": (
            "Simulates a compromised developer IAM access key performing rapid identity/secrets "
            "enumeration via Boto3 followed by CloudTrail StopLogging defense evasion."
        ),
        "expected_rules": ["ITDR-005", "ITDR-008"],
        "builder": build_leaked_key_exfil_scenario,
    },
    "federated_backdoor": {
        "id": "federated_backdoor",
        "name": "Okta Super-Admin Grant, OIDC Backdoor & Root Login",
        "description": (
            "Simulates unauthorized Okta SUPER_ADMIN elevation, creation of a rogue AWS OIDC "
            "identity provider, wildcard role trust-policy tampering, and AWS Root console access."
        ),
        "expected_rules": ["ITDR-006", "ITDR-009", "ITDR-010"],
        "builder": build_federated_backdoor_scenario,
    },
    "benign_baseline": {
        "id": "benign_baseline",
        "name": "Benign Corporate Baseline (Noise Check)",
        "description": (
            "Normal developer Okta MFA login and routine AWS read-only API calls. "
            "Expected to produce zero alerts."
        ),
        "expected_rules": [],
        "builder": build_benign_baseline_scenario,
    },
}
