# TrailGuard backend

This lightweight local API uses the project's existing FastAPI integration contract and Python's built-in SQLite driver. It does not collect host telemetry, run security tools, or perform AI analysis; its optional local event analysis is deterministic severity-based triage. The React/Vite frontend and its existing files are unchanged. See the [Day 7 Backend Demo Runbook](../docs/DAY7_BACKEND_DEMO.md) for the frozen API contract and reproducible demo steps.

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
| `GET` | `/api/metrics` | Returns stored event, alert, and incident counts. |
| `POST` | `/api/events/ingest` | Validates and stores a normalized event; returns it with HTTP `201`. |
| `POST` | `/api/events/ingest/wazuh` | Adapts one Wazuh JSON alert into a normalized event and matching alert; returns both with HTTP `201`. |
| `POST` | `/api/events/{event_id}/analyze` | Creates or refreshes a persisted rule-based event priority analysis. |
| `GET` | `/api/events/{event_id}/analysis` | Returns the stored analysis for an event. |
| `POST` | `/api/incidents` | Creates an incident and links optional existing alert IDs and event IDs. |
| `GET` | `/api/incidents/{incident_id}` | Returns an incident with linked IDs and status history. |
| `PATCH` | `/api/incidents/{incident_id}` | Updates incident fields and records status transitions. |

Events require `event_id`, an ISO 8601 `timestamp` with a timezone, `host`, `source_tool` (`Wazuh`, `Sysmon`, or `Suricata`), `event_type`, `severity` (`low`, `medium`, `high`, or `critical`), `description`, and `raw_reference`. Timestamps are normalized to UTC. Duplicate event IDs return HTTP `409`; invalid payloads return HTTP `422` with a structured error body.

### Wazuh alert ingestion

The Wazuh adapter accepts a single standard alert object with `id`, a timezone-aware `timestamp`, `agent.name`, and `rule.id`, `rule.level` (integer 0–15), `rule.description`, and optional `rule.groups`. Other Wazuh alert fields are accepted but not persisted. The event ID is `WAZUH-<id>`, its raw reference is `wazuh:alert:<id>`, and its host and description come from `agent.name` and `rule.description`. The first non-empty rule group becomes the title-cased event type (underscores become spaces); without one, the event type is `Wazuh rule <rule.id>`. Rule levels map to severity as 0–3 low, 4–7 medium, 8–11 high, and 12–15 critical. The same transaction stores an open alert linked to the event. Replayed IDs return HTTP `409`; malformed or timezone-naive timestamps return HTTP `422`.

This is an HTTP adapter, not a Wazuh collector: it neither connects to Wazuh nor verifies that a supplied alert originated there. Only use source alerts from a trusted integration. Tests and this documentation use synthetic fixture data, not live security activity.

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

Call `POST /api/events/{event_id}/analyze` after storing an event. The current provider-independent `EventInvestigator` interface uses a local rule-based implementation with no external service or additional dependency. It maps normalized severity to a stable priority score (low `10`, medium `35`, high `65`, critical `90`) and stores the result in SQLite, including `event_id`, `input_event_reference`, `score`, `severity`, `model_version`, `explanation`, `recommendations`, and `analyzed_at`. Repeating the request refreshes the same event's stored analysis; `GET /api/events/{event_id}/analysis` retrieves it. Unknown events or analyses return HTTP `404`.

The score is a severity-based triage aid, not a probability, machine-learning output, independent detection, or confirmation of malicious activity. The fallback recommends analyst review only; it performs no blocking, containment, or other response action. An external AI provider is not configured, and no credentials or provider dependency are required.

### Incident management

Create an incident with `title`, `description`, `severity`, optional `status` (`open`, `investigating`, or `resolved`), and optional `alert_ids`/`event_ids`. The API verifies every linked ID exists and stores direct alert and event associations. `GET /api/incidents/{incident_id}` returns the incident, linked IDs, and status history. `PATCH /api/incidents/{incident_id}` updates optional title, description, severity, or status fields and records status transitions.

Incident status changes require an API key configured in the backend process environment. Without a configured key, status updates are disabled with HTTP `503`; a missing or incorrect request key returns HTTP `401`. Other incident edits (title, description, severity) do not change status and do not require this key.

```powershell
$env:TRAILGUARD_API_KEY = "replace-with-a-private-local-key"
Invoke-RestMethod -Method Patch -Uri "http://127.0.0.1:8000/api/incidents/INC-EXAMPLE" `
  -ContentType "application/json" `
  -Headers @{ "X-API-Key" = $env:TRAILGUARD_API_KEY } `
  -Body (@{ status = "resolved" } | ConvertTo-Json)
```

Set a long, random private value through your deployment's secret/environment settings; never commit it or paste it into source code. Restart the backend after configuring it. This API-key check is a minimal MVP safeguard, not a substitute for user identity, authorization roles, HTTPS, or network restrictions. The API does not execute blocking, containment, or destructive response actions.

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

## Synthetic sample data

From the repository root, run:

```powershell
python -m backend.app.sample_data
```

This idempotently inserts two events and matching alerts clearly marked `SYNTHETIC SAMPLE ONLY` with `sample:` references. Their timestamps are refreshed when the script runs so they appear in the dashboard's recent time window. The API marks these alerts as simulated so the UI can distinguish them from real detections. It does not contact or simulate Wazuh, Sysmon, or Suricata.

## Tests

From the repository root:

```powershell
python -m unittest discover -s backend\tests -v
```

The tests use a temporary SQLite database and cover health, empty collection responses, normalized and Wazuh event validation/UTC normalization, duplicate handling, event-plus-alert persistence, alert pagination, persisted event analysis and severity score mappings, incident creation/association/status history/authorization/CORS preflight, stored-data metrics, and clearly labeled synthetic seeding. Wazuh-shaped test inputs are fixtures; no live source is configured.

## Integration notes

- The frontend can connect using its existing API client and `VITE_API_BASE_URL=http://localhost:8000`; no UI or frontend code changes are required.
- `/api/alerts` exposes a paginated stored-alert array; `/api/incidents` returns stored incidents. The sample script adds synthetic alerts for preview; this foundation has no live telemetry collector or incident-creation endpoint.
- Share the endpoint contract and local base URL with Saba and Kevin when wiring their respective frontend/integration work.
