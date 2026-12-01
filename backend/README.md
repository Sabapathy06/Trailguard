# TrailGuard backend

This lightweight local API uses the project's existing FastAPI integration contract and Python's built-in SQLite driver. It does not collect host telemetry, run security tools, or perform AI analysis. The React/Vite frontend and its existing files are unchanged.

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

The repository's `.env.example` already points `VITE_API_BASE_URL` at `http://localhost:8000`. If using a local frontend environment file, set:

```dotenv
VITE_API_BASE_URL=http://localhost:8000
```

Interactive API documentation is available at <http://127.0.0.1:8000/docs>.

## Endpoints

| Method | Path | Behavior |
| --- | --- | --- |
| `GET` | `/health` | Returns service and SQLite health. |
| `GET` | `/api/alerts` | Returns stored alerts, or `[]`. |
| `GET` | `/api/incidents` | Returns stored incidents, or `[]`. |
| `GET` | `/api/metrics` | Returns stored event, alert, and incident counts. |
| `POST` | `/api/events/ingest` | Validates and stores a normalized event; returns it with HTTP `201`. |

Events require `event_id`, an ISO 8601 `timestamp` with a timezone, `host`, `source_tool` (`Wazuh`, `Sysmon`, or `Suricata`), `event_type`, `severity` (`low`, `medium`, `high`, or `critical`), `description`, and `raw_reference`. Timestamps are normalized to UTC. Duplicate event IDs return HTTP `409`; invalid payloads return HTTP `422` with a structured error body.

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

This idempotently inserts two events clearly marked `SYNTHETIC SAMPLE ONLY` with `sample:` references. It does not contact or simulate Wazuh, Sysmon, or Suricata.

## Tests

From the repository root:

```powershell
python -m unittest discover -s backend\tests -v
```

The tests use a temporary SQLite database and cover health, empty collection responses, event validation and UTC normalization, duplicate handling, persistence, list responses, and stored-data metrics. The sample-data command can be run separately to check seeding.

## Integration notes

- The frontend can connect using its existing API client and `VITE_API_BASE_URL=http://localhost:8000`; no UI or frontend code changes are required.
- `/api/alerts` and `/api/incidents` expose stored records and correctly start empty. This foundation currently provides no alert/incident creation or telemetry-collector endpoints.
- Share the endpoint contract and local base URL with Saba and Kevin when wiring their respective frontend/integration work.
