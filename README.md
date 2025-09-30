# API Abuse Detection & Quarantine Service

This project delivers a FastAPI-based security layer that continuously inspects API traffic, detects abusive behaviours, and automatically quarantines risky clients before they impact downstream systems. It is intended to sit alongside your existing API gateway or backend, ingesting request metadata and responding with quarantine decisions and incident records.

---

## What You Get

- **Traffic ingestion pipeline** that records request metadata (client ID, IP, endpoint, method, payload size, status code, headers, timestamps).
- **Rule-driven detection engine** with out-of-the-box heuristics for:
  - Excessive request rates
  - Restricted endpoint probing
  - Credential stuffing attempts
  - Suspicious payload contents or sizes
- **Automatic quarantine workflow** that blocks future requests from offenders and logs auditable actions.
- **Admin API** for reviewing incidents, tuning thresholds, exporting logs, and manually releasing or quarantining clients.
- **Operational metrics** endpoint for quick visibility into request volumes, active quarantines, and recent incidents.

---

## Prerequisites

- Python 3.10 or newer
- SQLite (bundled with Python) for default persistence; swap to PostgreSQL/MySQL by updating the connection string

Optional tools:
- `uvicorn` for running the FastAPI application (installed with requirements)
- `httpie`/`curl`/Postman for testing endpoints

---

## Quick Start

1. **Clone the repository** (or copy the project into your workspace).
2. **Create and activate a virtual environment**:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate  # Windows: .venv\Scripts\activate
   ```
3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
4. **Run the API**:
   ```bash
   uvicorn app.main:app --reload
   ```
5. **Open the docs** at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) for interactive exploration.

---

## Configuration

Settings are defined in `app/core/config.py` and can be overridden via environment variables or a `.env` file in the project root. Common options include:

| Variable | Purpose | Default |
|----------|---------|---------|
| `APP_NAME` | Service title shown in docs | `API Abuse Detection Service` |
| `ENVIRONMENT` | Arbitrary environment label | `development` |
| `DATABASE_URL` | SQLAlchemy connection string | `sqlite:///./data.db` |
| `RATE_LIMIT_THRESHOLD` | Max requests before rate rule fires | `120` |
| `RATE_LIMIT_WINDOW_SECONDS` | Window for rate limiting | `60` |
| `RESTRICTED_ENDPOINT_THRESHOLD` | Attempts before restricted rule fires | `5` |
| `PAYLOAD_SIZE_THRESHOLD` | Payload size flag (bytes) | `1000000` |

Use JSON (e.g., `["/admin", "/internal"]`) for overriding `restricted_endpoints` in `.env`.

---

## How It Works

1. **Traffic ingestion** (`POST /traffic/ingest`)
   - Send request metadata for each API call your gateway observes.
   - The service logs the request, checks if the client is already quarantined, and runs all enabled detection rules.
   - Response indicates whether the request was accepted and if any rules fired, along with quarantine status.

2. **Detection engine**
   - Rules are defined in `app/detection/rules.py` and loaded dynamically with persisted thresholds.
   - Default rules ship in `app/detection/engine.py`; they can be tuned or disabled via the admin API.
   - When a rule triggers, an incident is recorded and the client is quarantined automatically.

3. **Quarantine lifecycle**
   - Quarantined clients are tracked in the `clients` table with `status="quarantined"` and a reason.
   - Future ingest calls for quarantined clients are rejected until the admin releases them.
   - All quarantine/release operations are logged in `quarantine_actions` for auditing.

4. **Administration & analytics** (`/admin/*`)
   - Inspect active clients, quarantine status, and incident history.
   - Export incidents to CSV for downstream analysis.
   - Adjust rule thresholds and enable/disable rules without redeploying.
   - Fetch lightweight metrics on requests, clients, and incidents.

---

## API Highlights

- `POST /traffic/ingest` — submit observed request metadata.
- `GET /admin/clients` — list all clients (filter by `status`).
- `POST /admin/clients/{client_id}/quarantine` — manually quarantine a client.
- `POST /admin/clients/{client_id}/release` — release a quarantined client.
- `GET /admin/incidents` — review recorded incidents; filter by `client_id` or unresolved status.
- `GET /admin/incidents/export` — download incidents as CSV.
- `PATCH /admin/rules/{rule_id}` — tune detection thresholds and enable/disable rules.
- `GET /admin/metrics` — fetch aggregate metrics.
- `GET /health` — simple heartbeat endpoint.

Swagger UI and ReDoc are automatically available at `/docs` and `/redoc` respectively when running locally.

---

## Data Model

- **clients** — Client identities and quarantine status.
- **request_logs** — Historical requests with metadata for analytics and rule evaluation.
- **incidents** — Detection events, including severity and resolution state.
- **detection_rules** — Persisted rule configuration so tweaks survive restarts.
- **quarantine_actions** — Audit trail of quarantines and releases.

All models live in `app/db/models.py`. Default storage is SQLite; switching databases only requires updating `DATABASE_URL` to a supported SQLAlchemy dialect.

---

## Extending the Project

- **Add new rules**: Create a subclass of `DetectionRule`, implement `evaluate`, and register it in `app/detection/engine.py`.
- **Integrate alerting**: Hook into incident creation within `MonitorService.evaluate_request` to send emails, Slack, or webhooks.
- **Build dashboards**: Consume the admin APIs to power UI panels or integrate with existing SIEM tooling.
- **Machine learning**: Drop in anomaly detection models by extending the detection engine or adding asynchronous background analysis.

---

## Operational Tips

- Rotate or archive `request_logs` if traffic volumes are high.
- Regularly review incidents and adjust thresholds to reduce false positives.
- Consider adding authentication/authorization around admin endpoints before deploying to production.
- Add automated tests (e.g., pytest + TestClient) to validate rules as they evolve.

---

## License & Usage

This template is provided as-is for educational or internal platform hardening. Adapt and integrate it into your environment based on your organization’s security policies.
