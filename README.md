# Turnstile

[![CI](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/turnstile/actions/workflows/ci.yml)

**Cloud identity threat detection and response — normalizes Okta and AWS CloudTrail telemetry into OCSF, evaluates declarative YAML detections, maps IAM blast radius, and logs dry-run containment directly onto alerts.**

Every federated cloud session crosses a gate: Okta authenticates the human, mints a SAML or OIDC assertion, and hands off to an AWS STS role that holds real permissions. **Turnstile** watches both sides of that crossing together:

- **Normalizes both sides to OCSF.** AWS CloudTrail (`Records[]`, JSON, NDJSON) and Okta System Logs map into OCSF classes `3001` (*Account Change*), `3002` (*Authentication*), and `6003` (*API Activity*).
- **Runs Detection-as-Code with CI unit tests.** Ten declarative YAML rules (`event_match`, sliding-window `threshold`, cross-source `sequence`, and Haversine `geo_velocity`) validated in CI against paired positive and negative test fixtures plus a zero-false-positive benign baseline.
- **Exports starting-point SIEM queries.** Every rule compiles deterministically into **Sigma YAML**, **CloudTrail Lake SQL**, and **Splunk SPL** from the Rules inspector.
- **Quantifies IAM exposure honestly.** Traverses `User → Okta Group → Assumable AWS Role → IAM Policy → Crown-Jewel Resource` via BFS—and reports unmapped principals as **Unknown**, never a fabricated low score.
- **Contains and restores in dry-run mode.** Clearing Okta/STS sessions, attaching an IAM explicit-deny quarantine policy, or disabling static keys logs directly onto each alert, updates the IAM graph state, outputs copyable AWS CLI / Okta REST commands, and can be reversed via **Lift Quarantine**.

---

## Invariants enforced in code

| Invariant | How it's enforced |
|---|---|
| **Deterministic core — zero LLM dependency** | OCSF normalization, sequence/threshold/geo-velocity evaluation, BFS exposure scoring, and Sigma/SQL/SPL transpilation are 100% deterministic Python. |
| **Unmapped identity = `Unknown`, never `0`** | `compute_blast_radius` returns `score: None, tier: "unknown"` when an actor is absent from the IAM graph so missing inventory is never rendered as low risk. |
| **Coverage is reported alongside blind spots** | Overview lists structural telemetry gaps (e.g., S3 Data Events, Entra/GCP, container runtime) and dynamically adds any disabled YAML rule to **Visibility Blind Spots**. |
| **Containment never auto-resolves** | Simulated playbooks move an incident to `contained` (and `restore_identity_access` returns it to `investigating`); only an analyst can mark `resolved_tp` or `resolved_fp`. |
| **Zero host credential or shell execution** | Turnstile never reads `~/.aws`, never invokes `subprocess`, and enforces a 10 MB JSON/NDJSON upload ceiling. |

---

## Architecture

```mermaid
flowchart LR
    CT["AWS CloudTrail\n(JSON / NDJSON)"] --> NORM["OCSF Normalizer\n(3001 / 3002 / 6003)"]
    OK["Okta System Logs\n(JSON / NDJSON)"] --> NORM
    SIM["Scenario Simulator"] --> NORM
    NORM --> DET["Detection-as-Code Engine\n(YAML: Match · Threshold · Sequence · Geo)"]
    DET --> GRAPH["IAM Exposure Graph\n(BFS · Unknown-Safe)"]
    GRAPH --> CORR["Cross-Source Incident\nCorrelator"]
    CORR --> DB[("PostgreSQL / SQLite")]
    SOAR["Dry-Run Containment\n& Lift Quarantine"] --> DB
    DET --> SIEM["Transpiler\n(Sigma · SQL · SPL)"]
    DB <--> UI["Apple HIG Web Console\n(React + TypeScript + ⌘K)"]
```

---

## Detection-as-Code Catalog

| Rule ID | Name | Sources | Strategy | MITRE ATT&CK |
|---|---|---|---|---|
| `ITDR-001` | Okta MFA Fatigue (Push Bombing) Followed by Approval | Okta | `sequence` | `T1621` |
| `ITDR-002` | Impossible Travel / Anomalous Geo-Velocity Authentication | Okta, CloudTrail | `geo_velocity` | `T1078.004` |
| `ITDR-003` | AWS IAM Admin or Wildcard Policy Attachment | CloudTrail | `event_match` | `T1098.003` |
| `ITDR-004` | Cross-User or Anomalous IAM Access Key Creation | CloudTrail | `event_match` | `T1098.001` |
| `ITDR-005` | AWS CloudTrail Logging Tampering / Defense Evasion | CloudTrail | `event_match` | `T1562.008` |
| `ITDR-006` | Federated Identity Backdoor / Wildcard Role Trust Policy | CloudTrail | `event_match` | `T1484.002` |
| `ITDR-007` | Cross-Source Okta MFA Reset → AWS STS Role Assumption | Okta + CloudTrail | `sequence` | `T1550.001` |
| `ITDR-008` | Rapid AWS Secrets & Identity Enumeration Burst | CloudTrail | `threshold` | `T1580` |
| `ITDR-009` | AWS Root Account Activity Detected | CloudTrail | `event_match` | `T1078.004` |
| `ITDR-010` | Suspicious Okta Super-Admin Privilege Grant | Okta | `event_match` | `T1098.003` |

---

## Quickstart (Docker Compose — Isolated)

```bash
docker compose up --build
```

- **Turnstile Console:** http://localhost:3000
- **OpenAPI Docs:** http://localhost:8000/docs

### Local Development & Test Suite

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m app.engine.validate_rules
pytest -v
ruff check app tests
```

---

## What has not been exercised

- **Live cloud polling & webhook ingestion:** Turnstile parses real CloudTrail and Okta JSON/NDJSON exports via upload and API, but does not poll live AWS SQS/S3 EventBridge queues or Okta Event Hooks in v0.2.
- **IAM policy condition evaluation:** The BFS exposure graph traverses seeded/imported role-to-policy-to-resource edges rather than evaluating full AWS IAM JSON `Condition` blocks (`aws:SourceVpc`, `StringLike`, permission boundaries, SCPs).
- **Live SOAR execution:** Playbooks intentionally emit verified CLI/API artifacts and mutate local state only; live execution against production Okta/AWS APIs is out of scope by design.
