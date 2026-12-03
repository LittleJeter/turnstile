# AegisID — Cloud ITDR & SOC Triage Platform

**AegisID** is a self-contained **Cloud Identity Threat Detection & Response (ITDR)** and **SOC Triage Platform** that normalizes **AWS CloudTrail** and **Okta System Logs** into an **OCSF-aligned schema**, evaluates **Detection-as-Code YAML rules** mapped to **MITRE ATT&CK Cloud**, quantifies **IAM blast radius** via identity graph traversal, correlates multi-stage incidents, and runs **safe simulated SOAR containment playbooks**.

---

## Architecture

```mermaid
flowchart LR
    CT["AWS CloudTrail\n(JSON / NDJSON)"] --> NORM["OCSF Normalizer\n(3001 / 3002 / 6003)"]
    OK["Okta System Logs\n(JSON / NDJSON)"] --> NORM
    SIM["Attack Scenario\nSimulator"] --> NORM
    NORM --> DET["Detection-as-Code Engine\n(YAML: Match / Threshold / Sequence / Geo)"]
    DET --> GRAPH["IAM Blast-Radius\nBFS Graph Engine"]
    GRAPH --> CORR["Cross-Source Incident\nCorrelator"]
    CORR --> DB[("PostgreSQL / SQLite")]
    SOAR["Simulated SOAR\nContainment Playbooks"] --> DB
    DB <--> UI["React + TypeScript\nSOC Analyst UI"]
```

---

## Key Capabilities

1. **OCSF Log Normalization (`backend/app/ingestion/normalizer.py`)**
   - Auto-detects AWS CloudTrail (`Records[]`, single JSON, NDJSON) and Okta System Log payloads.
   - Maps events to OCSF classes `3001` (*Account Change*), `3002` (*Authentication*), and `6003` (*API Activity*).
2. **Detection-as-Code Engine (`backend/detections/rules/*.yaml`)**
   - 10 declarative YAML rules supporting `event_match`, sliding-window `threshold` (with distinct field counting), multi-step cross-source `sequence`, and Haversine `geo_velocity` (impossible travel).
   - Validated in CI via `python -m app.engine.validate_rules` + paired positive/negative unit tests (`backend/detections/tests/*.yaml`) and a zero-false-positive benign baseline suite.
3. **IAM Blast-Radius Graph (`backend/app/services/blast_radius.py`)**
   - Models Okta Users → Okta Groups → AWS SAML Assumable Roles → IAM Policies → Crown-Jewel Resources (`SecretsManager`, `S3 PII Data Lake`, `EKS`, `CloudTrail`, `Okta Tenant`).
   - Computes a 0–100 blast-radius score and exact privilege-escalation chains for every alert and incident.
4. **Cross-Source Incident Correlation & SOC Triage**
   - Correlates related Okta + AWS alerts for the same identity into a single kill-chain incident.
   - Supports status transitions (`open`, `investigating`, `contained`, `resolved_tp`, `resolved_fp`), analyst notes, live rule dry-run testing, raw OCSF/source JSON inspection, and Markdown/JSON report export.
5. **Safe Simulated SOAR Containment Playbooks**
   - Executes in dry-run mode (mutating only AegisID's local database) and generates production-ready AWS CLI commands, explicit-deny IAM JSON policies (`AegisIDExplicitDenyQuarantine`, `aws:TokenIssueTime` STS revocation), and Okta REST API calls.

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

## Quickstart (Docker Compose — Fully Isolated)

```bash
docker compose up --build
```

- **SOC Analyst UI:** http://localhost:3000
- **FastAPI OpenAPI Docs:** http://localhost:8000/docs
- Ports bind strictly to `127.0.0.1` and containers communicate on a private Docker bridge network.

### Local Development (No Docker Required)

```bash
# 1. Backend (auto-seeds SQLite with 3 attack scenarios + benign baseline)
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload

# 2. Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

### Running Tests & Detection-as-Code CI Checks

```bash
cd backend
python -m app.engine.validate_rules
pytest -v
ruff check app tests
```

---

## Security & Threat Model of AegisID

- **Zero live credential access:** AegisID runs fully offline with pre-seeded telemetry and simulated containment playbooks; it never reads `~/.aws` or executes shell commands on the host.
- **Safe log ingestion:** Enforces a strict 10 MB upload ceiling, structured JSON/NDJSON parsing via `json.loads` (no `eval`), and Pydantic schema validation on all API and YAML inputs.
- **Container hardening:** Backend runs as non-root user (`uid 10001`), Nginx applies `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy`, and Compose ports bind to `127.0.0.1`.
