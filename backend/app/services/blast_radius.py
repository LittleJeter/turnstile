from collections import defaultdict, deque
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import IdentityEdge, IdentityNode


def seed_identity_graph(db: Session) -> None:
    """Seed realistic Okta + AWS IAM identity inventory and permission graph."""
    existing = db.scalar(select(IdentityNode.id).limit(1))
    if existing:
        return

    nodes = [
        # Human & service identities
        IdentityNode(
            id="user:alice.chen",
            node_type="user",
            provider="okta",
            display_name="Alice Chen",
            email="alice.chen@acme.io",
            arn="arn:aws:sts::123456789012:assumed-role/PlatformDeployRole/alice.chen@acme.io",
            privilege_level="elevated",
            criticality=70,
            mfa_enabled=True,
            active_access_keys=[],
            aliases=[
                "alice.chen@acme.io",
                "00u_alice.chen",
                "arn:aws:sts::123456789012:assumed-role/PlatformDeployRole/alice.chen@acme.io",
            ],
            meta={"department": "Platform Engineering", "title": "Senior SRE", "location": "New York, US"},
        ),
        IdentityNode(
            id="user:marcus.reed",
            node_type="user",
            provider="aws",
            display_name="Marcus Reed",
            email="marcus.reed@acme.io",
            arn="arn:aws:iam::123456789012:user/marcus.reed@acme.io",
            privilege_level="elevated",
            criticality=65,
            mfa_enabled=True,
            active_access_keys=[
                {"access_key_id": "AKIA4928MARCUSKEY01", "status": "Active", "created": "2025-11-14"}
            ],
            aliases=[
                "marcus.reed@acme.io",
                "arn:aws:iam::123456789012:user/marcus.reed@acme.io",
                "marcus.reed",
            ],
            meta={"department": "Core Backend", "title": "Staff Backend Engineer", "location": "Austin, US"},
        ),
        IdentityNode(
            id="user:priya.nair",
            node_type="user",
            provider="okta",
            display_name="Priya Nair",
            email="priya.nair@acme.io",
            arn="arn:aws:sts::123456789012:assumed-role/SecurityAdminRole/priya.nair@acme.io",
            privilege_level="admin",
            criticality=90,
            mfa_enabled=True,
            active_access_keys=[],
            aliases=[
                "priya.nair@acme.io",
                "00u_priya.nair",
                "arn:aws:sts::123456789012:assumed-role/SecurityAdminRole/priya.nair@acme.io",
            ],
            meta={"department": "Cloud Security", "title": "Principal IAM Engineer", "location": "San Francisco, US"},
        ),
        IdentityNode(
            id="user:david.kim",
            node_type="user",
            provider="okta",
            display_name="David Kim",
            email="david.kim@acme.io",
            arn="arn:aws:sts::123456789012:assumed-role/ReadOnlyEngineerRole/david.kim@acme.io",
            privilege_level="standard",
            criticality=25,
            mfa_enabled=True,
            active_access_keys=[],
            aliases=[
                "david.kim@acme.io",
                "00u_david.kim",
                "arn:aws:sts::123456789012:assumed-role/ReadOnlyEngineerRole/david.kim@acme.io",
            ],
            meta={"department": "Product Engineering", "title": "Software Engineer", "location": "San Francisco, US"},
        ),
        IdentityNode(
            id="user:svc-backup",
            node_type="user",
            provider="aws",
            display_name="svc-backup (IAM Service Account)",
            email=None,
            arn="arn:aws:iam::123456789012:user/svc-backup",
            privilege_level="elevated",
            criticality=75,
            mfa_enabled=False,
            active_access_keys=[
                {"access_key_id": "AKIAIOSFODNN7ROGUE01", "status": "Active", "created": "2026-12-02"}
            ],
            aliases=["svc-backup", "arn:aws:iam::123456789012:user/svc-backup"],
            meta={"department": "Infrastructure", "title": "Automated Backup Principal"},
        ),
        IdentityNode(
            id="user:aws-root",
            node_type="user",
            provider="aws",
            display_name="AWS Account Root (123456789012)",
            email="root@aws.acme.io",
            arn="arn:aws:iam::123456789012:root",
            privilege_level="admin",
            criticality=100,
            mfa_enabled=True,
            active_access_keys=[],
            aliases=["root@aws.acme.io", "arn:aws:iam::123456789012:root", "root"],
            meta={"department": "Cloud Governance", "title": "Break-Glass Root Account"},
        ),
        # Okta Groups
        IdentityNode(
            id="group:okta-devops",
            node_type="group",
            provider="okta",
            display_name="Okta: DevOps-Prod-SSO",
            privilege_level="elevated",
            criticality=75,
        ),
        IdentityNode(
            id="group:okta-secadmins",
            node_type="group",
            provider="okta",
            display_name="Okta: Cloud-Security-Admins",
            privilege_level="admin",
            criticality=95,
        ),
        IdentityNode(
            id="group:okta-engineers",
            node_type="group",
            provider="okta",
            display_name="Okta: Engineering-ReadOnly",
            privilege_level="standard",
            criticality=20,
        ),
        # AWS IAM Roles
        IdentityNode(
            id="role:platform-deploy",
            node_type="aws_role",
            provider="aws",
            display_name="AWS Role: PlatformDeployRole",
            arn="arn:aws:iam::123456789012:role/PlatformDeployRole",
            privilege_level="elevated",
            criticality=85,
        ),
        IdentityNode(
            id="role:security-admin",
            node_type="aws_role",
            provider="aws",
            display_name="AWS Role: SecurityAdminRole",
            arn="arn:aws:iam::123456789012:role/SecurityAdminRole",
            privilege_level="admin",
            criticality=95,
        ),
        IdentityNode(
            id="role:data-lake-admin",
            node_type="aws_role",
            provider="aws",
            display_name="AWS Role: ProductionDataLakeAdmin",
            arn="arn:aws:iam::123456789012:role/ProductionDataLakeAdmin",
            privilege_level="admin",
            criticality=92,
        ),
        IdentityNode(
            id="role:readonly-eng",
            node_type="aws_role",
            provider="aws",
            display_name="AWS Role: ReadOnlyEngineerRole",
            arn="arn:aws:iam::123456789012:role/ReadOnlyEngineerRole",
            privilege_level="standard",
            criticality=20,
        ),
        # AWS Policies
        IdentityNode(
            id="policy:platform-iam-deploy",
            node_type="aws_policy",
            provider="aws",
            display_name="Policy: PlatformDeployIAMAndEKS",
            arn="arn:aws:iam::123456789012:policy/PlatformDeployIAMAndEKS",
            privilege_level="elevated",
            criticality=85,
        ),
        IdentityNode(
            id="policy:admin-access",
            node_type="aws_policy",
            provider="aws",
            display_name="Policy: AdministratorAccess (*:*)" ,
            arn="arn:aws:iam::aws:policy/AdministratorAccess",
            privilege_level="admin",
            criticality=100,
        ),
        IdentityNode(
            id="policy:secrets-cloudtrail",
            node_type="aws_policy",
            provider="aws",
            display_name="Policy: BackendSecretsAndOps",
            arn="arn:aws:iam::123456789012:policy/BackendSecretsAndOps",
            privilege_level="elevated",
            criticality=80,
        ),
        IdentityNode(
            id="policy:readonly",
            node_type="aws_policy",
            provider="aws",
            display_name="Policy: ReadOnlyAccess",
            arn="arn:aws:iam::aws:policy/ReadOnlyAccess",
            privilege_level="standard",
            criticality=20,
        ),
        # Crown-Jewel & Standard Resources
        IdentityNode(
            id="res:prod-db-secrets",
            node_type="resource",
            provider="aws",
            display_name="SecretsManager: prod/db-master & stripe-api",
            arn="arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-master",
            privilege_level="crown_jewel",
            criticality=95,
        ),
        IdentityNode(
            id="res:customer-data-lake",
            node_type="resource",
            provider="aws",
            display_name="S3: acme-prod-customer-datalake (PII)",
            arn="arn:aws:s3:::acme-prod-customer-datalake",
            privilege_level="crown_jewel",
            criticality=92,
        ),
        IdentityNode(
            id="res:prod-eks",
            node_type="resource",
            provider="aws",
            display_name="EKS: prod-us-east-1-payments",
            arn="arn:aws:eks:us-east-1:123456789012:cluster/prod-us-east-1-payments",
            privilege_level="crown_jewel",
            criticality=90,
        ),
        IdentityNode(
            id="res:cloudtrail-org",
            node_type="resource",
            provider="aws",
            display_name="CloudTrail: org-master-trail",
            arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/org-master-trail",
            privilege_level="crown_jewel",
            criticality=88,
        ),
        IdentityNode(
            id="res:okta-tenant",
            node_type="resource",
            provider="okta",
            display_name="Okta Production IdP Tenant",
            privilege_level="crown_jewel",
            criticality=98,
        ),
        IdentityNode(
            id="res:dev-artifacts",
            node_type="resource",
            provider="aws",
            display_name="S3: acme-dev-artifacts",
            arn="arn:aws:s3:::acme-dev-artifacts",
            privilege_level="standard",
            criticality=25,
        ),
    ]
    # Clean stray trailing comma in display name
    for n in nodes:
        if n.id == "policy:admin-access":
            n.display_name = "Policy: AdministratorAccess (*:*)"

    db.add_all(nodes)
    db.flush()

    edges = [
        # Alice Chen -> Okta DevOps -> PlatformDeployRole -> Policies -> Crown Jewels
        IdentityEdge(source_id="user:alice.chen", target_id="group:okta-devops", relation="MEMBER_OF", description="Okta group membership"),
        IdentityEdge(source_id="group:okta-devops", target_id="role:platform-deploy", relation="CAN_ASSUME", description="SAML 2.0 federation trust"),
        IdentityEdge(source_id="role:platform-deploy", target_id="policy:platform-iam-deploy", relation="HAS_POLICY", description="Attached managed policy"),
        IdentityEdge(source_id="policy:platform-iam-deploy", target_id="res:prod-db-secrets", relation="ACCESSES", description="secretsmanager:GetSecretValue"),
        IdentityEdge(source_id="policy:platform-iam-deploy", target_id="res:prod-eks", relation="ACCESSES", description="eks:* deployment control"),
        # Marcus Reed -> BackendSecretsAndOps -> Secrets & CloudTrail
        IdentityEdge(source_id="user:marcus.reed", target_id="policy:secrets-cloudtrail", relation="HAS_POLICY", description="Direct IAM user policy"),
        IdentityEdge(source_id="policy:secrets-cloudtrail", target_id="res:prod-db-secrets", relation="ACCESSES", description="secretsmanager:GetSecretValue"),
        IdentityEdge(source_id="policy:secrets-cloudtrail", target_id="res:cloudtrail-org", relation="ACCESSES", description="Over-permissive cloudtrail:*"),
        # Priya Nair -> Okta Security Admins -> SecurityAdminRole + Okta Tenant -> AdminAccess
        IdentityEdge(source_id="user:priya.nair", target_id="group:okta-secadmins", relation="MEMBER_OF", description="Okta privileged group"),
        IdentityEdge(source_id="group:okta-secadmins", target_id="res:okta-tenant", relation="ACCESSES", description="Okta Super Admin control plane"),
        IdentityEdge(source_id="group:okta-secadmins", target_id="role:security-admin", relation="CAN_ASSUME", description="SAML 2.0 privileged federation"),
        IdentityEdge(source_id="role:security-admin", target_id="role:data-lake-admin", relation="CAN_ASSUME", description="Cross-role trust escalation"),
        IdentityEdge(source_id="role:security-admin", target_id="policy:admin-access", relation="HAS_POLICY", description="Full account admin"),
        IdentityEdge(source_id="role:data-lake-admin", target_id="res:customer-data-lake", relation="ACCESSES", description="s3:* full data lake access"),
        IdentityEdge(source_id="policy:admin-access", target_id="res:prod-db-secrets", relation="ACCESSES", description="Wildcard *:*"),
        IdentityEdge(source_id="policy:admin-access", target_id="res:customer-data-lake", relation="ACCESSES", description="Wildcard *:*"),
        IdentityEdge(source_id="policy:admin-access", target_id="res:cloudtrail-org", relation="ACCESSES", description="Wildcard *:*"),
        # AWS Root -> AdminAccess
        IdentityEdge(source_id="user:aws-root", target_id="policy:admin-access", relation="HAS_POLICY", description="Unrestricted AWS Root principal"),
        # svc-backup -> Customer Data Lake
        IdentityEdge(source_id="user:svc-backup", target_id="policy:admin-access", relation="HAS_POLICY", description="Escalated AdministratorAccess"),
        # David Kim -> ReadOnlyEngineerRole -> Dev Artifacts
        IdentityEdge(source_id="user:david.kim", target_id="group:okta-engineers", relation="MEMBER_OF", description="Okta standard engineering"),
        IdentityEdge(source_id="group:okta-engineers", target_id="role:readonly-eng", relation="CAN_ASSUME", description="SAML read-only federation"),
        IdentityEdge(source_id="role:readonly-eng", target_id="policy:readonly", relation="HAS_POLICY", description="ReadOnlyAccess"),
        IdentityEdge(source_id="policy:readonly", target_id="res:dev-artifacts", relation="ACCESSES", description="s3:GetObject"),
    ]
    db.add_all(edges)
    db.commit()


def resolve_identity_node(db: Session, actor_id: str) -> IdentityNode | None:
    """Resolve an arbitrary Okta email, AWS ARN, or username to its IdentityNode."""
    if not actor_id:
        return None
    needle = actor_id.strip().lower()
    nodes = db.scalars(select(IdentityNode)).all()
    for node in nodes:
        if node.id.lower() == needle:
            return node
        if node.email and node.email.lower() == needle:
            return node
        if node.arn and node.arn.lower() == needle:
            return node
        if any(str(alias).lower() == needle for alias in (node.aliases or [])):
            return node

    # Fallback substring match on ARN suffix / email embedded in assumed-role session name
    for node in nodes:
        if node.node_type != "user":
            continue
        if node.email and node.email.lower() in needle:
            return node
        if node.display_name and node.display_name.lower() in needle:
            return node
    return None


def compute_blast_radius(db: Session, actor_id: str) -> dict[str, Any]:
    """Traverse the IAM & Okta graph via BFS to quantify identity blast radius."""
    start_node = resolve_identity_node(db, actor_id)
    if not start_node:
        # Invariant: An unmapped identity never receives a fabricated numeric exposure score.
        return {
            "actor_id": actor_id,
            "resolved_node_id": None,
            "is_known_identity": False,
            "score": None,
            "tier": "unknown",
            "reachable_crown_jewels": [],
            "paths": [],
            "graph_nodes": [],
            "graph_edges": [],
            "identity": None,
        }

    all_nodes = {n.id: n for n in db.scalars(select(IdentityNode)).all()}
    all_edges = db.scalars(select(IdentityEdge)).all()

    adj: dict[str, list[IdentityEdge]] = defaultdict(list)
    for edge in all_edges:
        adj[edge.source_id].append(edge)

    visited_nodes: set[str] = {start_node.id}
    traversed_edges: list[IdentityEdge] = []
    seen_edge_ids: set[int] = set()
    paths_to_resources: list[list[dict[str, Any]]] = []
    crown_jewels: dict[str, IdentityNode] = {}

    queue: deque[tuple[str, list[str]]] = deque([(start_node.id, [start_node.id])])
    while queue:
        curr_id, path = queue.popleft()
        curr_node = all_nodes[curr_id]
        if curr_node.node_type == "resource":
            if curr_node.privilege_level == "crown_jewel":
                crown_jewels[curr_node.id] = curr_node
            paths_to_resources.append(
                [
                    {
                        "id": nid,
                        "display_name": all_nodes[nid].display_name,
                        "node_type": all_nodes[nid].node_type,
                        "provider": all_nodes[nid].provider,
                    }
                    for nid in path
                ]
            )
            continue

        for edge in adj.get(curr_id, []):
            if edge.id not in seen_edge_ids:
                seen_edge_ids.add(edge.id)
                traversed_edges.append(edge)
            if edge.target_id not in path:
                visited_nodes.add(edge.target_id)
                queue.append((edge.target_id, [*path, edge.target_id]))

    # Compute blast radius score (0-100) from max reachable criticality + breadth bonus
    max_crit = max((all_nodes[nid].criticality for nid in visited_nodes), default=start_node.criticality)
    cj_bonus = min(len(crown_jewels) * 5, 15)
    admin_bonus = 10 if any(all_nodes[nid].privilege_level == "admin" for nid in visited_nodes) else 0
    score = min(100, int(max_crit * 0.8 + cj_bonus + admin_bonus))
    if score >= 85:
        tier = "critical"
    elif score >= 65:
        tier = "high"
    elif score >= 40:
        tier = "medium"
    else:
        tier = "low"

    graph_nodes = [
        {
            "id": all_nodes[nid].id,
            "display_name": all_nodes[nid].display_name,
            "node_type": all_nodes[nid].node_type,
            "provider": all_nodes[nid].provider,
            "privilege_level": all_nodes[nid].privilege_level,
            "criticality": all_nodes[nid].criticality,
            "is_quarantined": all_nodes[nid].is_suspended or all_nodes[nid].quarantine_policy_attached,
        }
        for nid in sorted(visited_nodes)
    ]
    graph_edges = [
        {
            "id": e.id,
            "source": e.source_id,
            "target": e.target_id,
            "relation": e.relation,
            "description": e.description,
        }
        for e in traversed_edges
    ]

    return {
        "actor_id": actor_id,
        "resolved_node_id": start_node.id,
        "is_known_identity": True,
        "score": score,
        "tier": tier,
        "reachable_crown_jewels": [
            {
                "id": cj.id,
                "display_name": cj.display_name,
                "provider": cj.provider,
                "criticality": cj.criticality,
                "arn": cj.arn,
            }
            for cj in sorted(crown_jewels.values(), key=lambda x: x.criticality, reverse=True)
        ],
        "paths": paths_to_resources[:8],
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
        "identity": start_node,
    }
