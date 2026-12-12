# TrailGuard backend

This API uses the project's existing FastAPI integration contract and SQLite database. It accepts explicitly submitted normalized events and Wazuh-, Sysmon-, or Suricata-shaped telemetry, applies deterministic detection rules, computes a provisional or trained anomaly score, and correlates nearby events. It does not run host collectors or security tools. Gemini analysis is optional and requires a server-side key; without it, investigation uses local evidence synthesis. The React/Vite frontend displays backend data only and shows empty/error states instead of synthetic records. See the [Day 7 Backend Runbook](../docs/DAY7_BACKEND_DEMO.md) for local API setup and test instructions.

## Requirements

- Python 3.10 or newer
- `pip`

Install dependencies from the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
```

For the API tests, install the small development-only HTTP client as well:

```powershell
python -m pip install -r backend\requirements-dev.txt
```

## Start locally

Run this from the repository root:

```powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

The database is created at `backend/data/trailguard.db` on first start. Set `TRAILGUARD_DB_PATH` to use another SQLite file. The API binds to loopback by default and allows the existing Vite development ports 3000 and 5173 for browser requests.

Vite does not load `.env.example` automatically. For local development, create a repository-root `.env.local` file (ignored by Git) with:

```dotenv
VITE_API_BASE_URL=http://localhost:8000
```

Restart the Vite dev server after changing the value. This localhost URL is only for a frontend running on the same machine as the API. A hosted preview needs a deployed, browser-reachable backend URL configured in that preview's build environment; pushing a diff does not deploy the API.

Interactive API documentation is available at <http://127.0.0.1:8000/docs>.

## Endpoints

| Method | Path | Behavior |
| --- | --- | --- |
| `GET` | `/health` | Returns service and SQLite health. |
| `GET` | `/api/alerts` | Returns a paginated array of stored alerts, or `[]`. |
| `GET` | `/api/incidents` | Returns stored incidents, or `[]`. |
| `POST` | `/api/incidents/{incident_id}/notes` | Adds a persisted analyst note; requires analyst/admin bearer auth. |
| `PATCH` | `/api/alerts/{alert_id}` | Updates alert triage status; requires analyst/admin bearer auth. |
| `GET/POST` | `/api/soar/queue`, `/api/soar/proposals` | Read or queue human-reviewed response proposals; requires analyst/admin auth. |
| `POST` | `/api/soar/{action_id}/approve` or `/reject` | Admin review; approval is dry-run only and never executes a response. |
| `GET` | `/api/audit` | Returns audit records; requires analyst/admin bearer auth. |
| `GET` | `/api/metrics` | Returns stored event, alert, and incident counts. |
| `POST` | `/api/events/ingest` | Validates and stores a normalized event; returns it with HTTP `201`. |
| `POST` | `/api/events/ingest/wazuh` | Adapts one Wazuh JSON alert, then returns its normalized event and a matching alert if a detection rule fires. |
| `POST` | `/api/events/ingest/telemetry` | Normalizes a Sysmon, Suricata, or canonical event JSON object and runs detection, scoring, and correlation. |
| `POST` | `/api/events/{event_id}/analyze` | Creates or refreshes a persisted hybrid investigation using local rules/ML and optional Gemini. |
| `GET` | `/api/events/{event_id}/analysis` | Returns the stored analysis for an event. |
| `GET` | `/api/ml/status` | Returns ML-model and optional AI-provider status. |
| `POST` | `/api/ml/train` | Trains the local model from stored events; requires an admin bearer token. Synthetic bootstrap training can be disabled in its request body. |
| `GET/POST` | `/api/auth/*` | Status, bootstrap, login, current-user, and admin user management. |
| `POST` | `/api/incidents` | Creates an incident and links optional existing alert IDs and event IDs. |
| `GET` | `/api/incidents/{incident_id}` | Returns an incident with linked IDs and status history. |
| `PATCH` | `/api/incidents/{incident_id}` | Updates incident fields and records status transitions. |

Events require `event_id`, an ISO 8601 `timestamp` with a timezone, `host`, `source_tool` (`Wazuh`, `Sysmon`, or `Suricata`), `event_type`, `severity` (`low`, `medium`, `high`, or `critical`), `description`, and `raw_reference`. Timestamps are normalized to UTC. Duplicate event IDs return HTTP `409`; invalid payloads return HTTP `422` with a structured error body.

### Wazuh alert ingestion

The Wazuh adapter accepts one alert object with `id`, a timezone-aware `timestamp`, `agent.name`, and `rule.id`, `rule.level` (integer 0–15), `rule.description`, and optional `rule.groups`, `data`, and `full_log`. The event ID is `WAZUH-<id>`, its raw reference is `wazuh:alert:<id>`, and its host and description come from the agent and rule. Rule levels map to severity as 0–3 low, 4–7 medium, 8–11 high, and 12–15 critical. The active detection engine decides whether an alert is created; a high/critical severity or a matching deterministic rule generates one. Events and any resulting alert/correlation are persisted transactionally. Replayed IDs return HTTP `409`; malformed or timezone-naive timestamps return HTTP `422`.

This is an HTTP adapter, not a Wazuh collector: it neither connects to Wazuh nor verifies that a supplied alert originated there. Only use source alerts from a trusted integration. Tests and this documentation use synthetic fixture data, not live security activity.

The generic telemetry endpoint accepts the source-specific formats implemented by the normalizer. Sysmon inputs require an event/record ID, timestamp (`timestamp` or `UtcTime`), and host (`host` or `Computer`). Suricata inputs require a timestamp, host/sensor, event ID/flow ID, and signature/event type. Canonical normalized `SecurityEvent` objects are also accepted. Unrecognized or incomplete payloads return `422`. Example Sysmon request:

```powershell
$event = @{
  source_tool = "Sysmon"
  EventRecordID = "FIXTURE-RECORD-001"
  EventID = 10
  UtcTime = "2026-01-15 10:00:00"
  Computer = "fixture-workstation-01"
  TargetImage = "C:\Windows\System32\lsass.exe"
  description = "SYNTHETIC FIXTURE: credential-access test; no host activity occurred."
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/events/ingest/telemetry `
  -ContentType "application/json" -Body $event
```

Ingestion endpoints are rate-limited. Set `WAZUH_INGEST_TOKEN` on the server to require `X-Ingest-Token` (or `X-Wazuh-Token`) on all three ingestion routes. Set `TRAILGUARD_REQUIRE_INGEST_TOKEN=true` as well to fail closed with HTTP `503` if the token is not configured. Set `TRAILGUARD_REQUIRE_AUTH_FOR_READS=true` to require bearer authentication for alert, incident, metrics, and analysis reads and for incident creation. Do not expose the local API to the public internet without HTTPS, access control, and deployment hardening.

### Render deployment readiness and cost

`render.yaml` defines a Free Python backend (`trailguard-fastapi`) and a static frontend. The Free plan has no persistent disk: SQLite and model files are ephemeral and can be lost when the service restarts, redeploys, or spins down; cold starts may delay the first request. The blueprint restricts CORS to the hosted frontend and local development origins, requires authenticated API reads, fails closed on ingestion until `WAZUH_INGEST_TOKEN` is configured, and disables public first-admin bootstrap. Configure these values in Render's secret settings before exposing the service:

- `WAZUH_INGEST_TOKEN`: a long random token for a trusted forwarder.
- `AUTH_ADMIN_USERNAME` and `AUTH_ADMIN_PASSWORD`: initial admin credentials; the password must be at least 8 characters.
- `AUTH_SECRET` is generated by Render. Keep it stable to preserve sessions.
- `GEMINI_API_KEY` is optional and may create separate usage charges; leave it unset to use local evidence synthesis.

The blueprint points the frontend at `https://trailguard-fastapi.onrender.com`. The previously used `trailguard-backend.onrender.com` URL returned 404 for the FastAPI `/health` route during verification; deploy the Python Blueprint service and verify `/health` before configuring a real telemetry forwarder.

The admin is provisioned from server-side credentials when `/api/auth/status` or login initializes authentication. Public bootstrap is disabled in this Render configuration. Local development keeps its previous unauthenticated-read behavior unless the auth environment flag is enabled.

Synthetic request example (PowerShell):

```powershell
$wazuhAlert = @{
  id = "FIXTURE-ALERT-001"
  timestamp = "2026-01-15T10:00:00-05:00"
  agent = @{ id = "001"; name = "fixture-endpoint-01" }
  rule = @{
    id = "5710"
    level = 10
    description = "SYNTHETIC FIXTURE: repeated authentication failures"
    groups = @("authentication_failed", "syslog")
  }
  full_log = "SYNTHETIC FIXTURE ONLY; no host activity was performed."
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/events/ingest/wazuh `
  -ContentType "application/json" -Body $wazuhAlert
```

### Alert pagination

`GET /api/alerts` accepts `limit` (default `50`, range `1`–`100`) and `offset` (default `0`, non-negative). The JSON response remains a plain array for existing frontend clients. Pagination metadata is returned in `X-Total-Count`, `X-Limit`, and `X-Offset` headers. Results are ordered by `created_at` descending, then `alert_id` ascending for stable ties. For example, `/api/alerts?limit=25&offset=25` requests the second page of 25.

### Event analysis (Day 4)

Call `POST /api/events/{event_id}/analyze` after storing an event. The active investigator runs deterministic rule evaluation, anomaly scoring, and event correlation; it may call Gemini only when `GEMINI_API_KEY` is configured. Without a configured provider, the API reports local evidence synthesis and does not claim that output is AI-generated. The result is stored in SQLite with severity, model/provider status, evidence-based explanation, recommendations, matched detection rules, MITRE phases, and correlated event IDs. On declared benign test events, the legacy severity-priority mapping is retained (low `10`, medium `35`, high `65`, critical `90`). Repeating the request refreshes the same event's stored analysis; `GET /api/events/{event_id}/analysis` retrieves it. Unknown events or analyses return HTTP `404`.

Provisional cold-start scores are statistical triage aids, not calibrated probabilities or proof of malicious activity. The model requires sufficient event data or labeled training samples before it can report a trained IsolationForest score. Investigation recommends analyst review only; this pipeline does not block, contain, or execute response actions.

`POST /api/ml/train` requires a bearer token belonging to an admin. For local setup, check `/api/auth/status`, bootstrap the first admin through `/api/auth/bootstrap`, then use its returned access token. Set `AUTH_SECRET` to a long random value before using persistent accounts or tokens; the ephemeral development secret invalidates tokens on process restart.

### Incident management

Create an incident with `title`, `description`, `severity`, optional `status` (`open`, `investigating`, or `resolved`), `alert_ids`/`event_ids`, or frontend-compatible `linked_alert_id`/`linked_event_id`. The API verifies every linked ID exists and stores direct associations. `GET /api/incidents/{incident_id}` returns linked IDs, signal details, timeline, analyst notes, and status history. `PATCH /api/incidents/{incident_id}` updates incident fields and records status transitions. A valid analyst/admin bearer token can authorize status changes; the local `TRAILGUARD_API_KEY` remains a compatibility option.

Incident status changes require an authenticated analyst/admin bearer token or a configured API key. Without either, status updates are rejected. Other incident edits (title, description, severity) do not change status and do not require this key.

```powershell
$env:TRAILGUARD_API_KEY = "replace-with-a-private-local-key"
Invoke-RestMethod -Method Patch -Uri "http://127.0.0.1:8000/api/incidents/INC-EXAMPLE" `
  -ContentType "application/json" `
  -Headers @{ "X-API-Key" = $env:TRAILGUARD_API_KEY } `
  -Body (@{ status = "resolved" } | ConvertTo-Json)
```

Set a long, random private value through your deployment's secret/environment settings; never commit it or paste it into source code. Restart the backend after configuring it. This is a minimal MVP safeguard, not a substitute for HTTPS, deployment hardening, or production-ready identity operations. The API does not execute blocking, containment, or destructive response actions.

The analyst console supports alert status updates, incident notes, audit-log viewing, and a dry-run SOAR proposal queue. Proposal approval only marks the request `APPROVED_DRY_RUN`; no action is executed against hosts, firewalls, or networks. Notes, alert triage, SOAR, and audit reads require a bearer token. Admin-only operations include user creation, ML training, and SOAR approvals/rejections.

Example:

```powershell
$event = @{
  event_id = "LOCAL-EVT-001"
  timestamp = "2026-01-15T10:00:00Z"
  host = "sample-host-01"
  source_tool = "Wazuh"
  event_type = "Authentication anomaly"
  severity = "medium"
  description = "Local API contract check; not a real detection."
  raw_reference = "local:test-001"
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/events/ingest `
  -ContentType "application/json" -Body $event
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/metrics
```

## Real-data presentation mode

The application does not seed demo alerts or incidents and the frontend does not generate fallback detections when the backend is unavailable. On startup, the database removes only events with both a `SYNTHETIC SAMPLE ONLY` description prefix and a `sample:` raw reference, plus matching explicitly labeled synthetic alerts. Other events and alerts are preserved. No live telemetry collector is bundled: configure an authorized source to forward events to the documented ingestion endpoint before expecting real records.

ML training does not use a generated synthetic baseline by default. It requires enough valid stored telemetry and reports that it cannot train when the minimum is not met.

## Tests

From the repository root:

```powershell
python -m unittest discover -s backend\tests -v
```

The tests use temporary SQLite databases and synthetic fixtures. They cover health, normalized/Wazuh/Sysmon payload validation, UTC normalization, duplicate handling, detection-driven alert creation, anomaly-score persistence, benign suppression, alert pagination, persisted hybrid analyses, incident associations/history, auth/CORS behavior, ML validation/training, and removal of explicitly labeled seed records without deleting real records. No live telemetry source is configured.

## Integration notes

- The frontend connects using `VITE_API_BASE_URL=http://localhost:8000`; when the backend is disconnected, it displays empty/error states instead of sample records.
- `/api/alerts` exposes a paginated stored-alert array; `/api/incidents` returns stored incidents. There is no live telemetry collector; the API processes only submitted payloads.
- Share the endpoint contract and local base URL with Saba and Kevin when wiring their respective frontend/integration work.
