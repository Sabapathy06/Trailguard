# Day 7 Backend Demo Runbook

This document is the current backend API and local demo contract. It supersedes the proposed routes and CORS values in the older API handoff. The backend is a local MVP; no public FastAPI deployment is configured by this repository.

## Requirements and startup

Use Python 3.10+ and run these commands from the repository root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Keep the API terminal open. Verify it from another PowerShell window:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

Expected response:

```json
{"status":"ok","database":"connected"}
```

The SQLite database defaults to `backend/data/trailguard.db`; set `TRAILGUARD_DB_PATH` before startup to use another file. Startup creates any missing tables with `CREATE TABLE IF NOT EXISTS`, so restarting against the same database preserves existing events, alerts, analyses, and incidents. To verify restart persistence, stop Uvicorn with `Ctrl+C`, start it again with the same database path, and recheck `/health` and `/api/metrics`.

## Frozen API contract

All timestamps supplied to ingestion must include a timezone; the backend normalizes them to UTC. The normalized event fields are `event_id`, `timestamp`, `host`, `source_tool` (`Wazuh`, `Sysmon`, or `Suricata`), `event_type`, `severity` (`low`, `medium`, `high`, or `critical`), `description`, and `raw_reference`.

| Method and path | Contract |
| --- | --- |
| `GET /health` | Service and SQLite health. |
| `POST /api/events/ingest` | Store one normalized event and run detection, provisional/trained anomaly scoring, and correlation; `201`, duplicate ID `409`, invalid payload `422`. |
| `POST /api/events/ingest/wazuh` | Normalize one Wazuh alert and run the same pipeline. A linked alert is stored only when detection fires. This is an HTTP adapter, not a Wazuh collector. |
| `POST /api/events/ingest/telemetry` | Normalize a Sysmon, Suricata, or canonical event JSON object, then run detection, scoring, and correlation. |
| `GET /api/alerts?limit=50&offset=0` | Plain JSON array (frontend-compatible); `limit` range 1–100, offset non-negative. `X-Total-Count`, `X-Limit`, and `X-Offset` carry page metadata. |
| `GET /api/incidents` | Plain array of stored incidents. |
| `POST /api/incidents` | Create an incident and optionally link existing `alert_ids`/`event_ids` or frontend-compatible singular link IDs; missing associations are rejected. |
| `GET /api/incidents/{incident_id}` | Incident details, linked IDs, signal details, timeline, notes, and status history. |
| `POST /api/incidents/{incident_id}/notes` | Add an analyst note; analyst/admin bearer token required. |
| `PATCH /api/incidents/{incident_id}` | Update incident fields and status history. A valid analyst/admin token authorizes status changes; otherwise the configured `X-API-Key` compatibility check applies. |
| `PATCH /api/alerts/{alert_id}` | Update alert triage status; analyst/admin bearer token required. |
| `GET /api/soar/queue`, `POST /api/soar/proposals` | Read or queue dry-run response proposals; analyst/admin token required. |
| `POST /api/soar/{action_id}/approve` or `/reject` | Admin-only review. Approval remains a dry-run state and does not execute the action. |
| `GET /api/audit` | Read audit history; analyst/admin bearer token required. |
| `POST /api/events/{event_id}/analyze` | Persist a hybrid local investigation with deterministic rules, anomaly score, correlation, and optional Gemini provider metadata. |
| `GET /api/events/{event_id}/analysis` | Retrieve the stored analysis. |
| `GET /api/ml/status` | Report model training state and optional AI provider configuration. |
| `POST /api/ml/train` | Train the local model from stored events; admin bearer authentication required. Accepts `include_synthetic_baseline` to explicitly enable/disable demo bootstrap samples. |
| `/api/auth/*` | Bootstrap/login/status/current-user and admin user management. |
| `GET /api/metrics` | Dashboard event, alert, and incident counts. |

Errors use a structured object shaped as `{"status":"error","error":{"code":"...","message":"..."}}`; validation errors may include `details`.

The browser CORS policy allows `GET`, `POST`, and `PATCH`; request headers `Authorization`, `Content-Type`, `X-API-Key`, and ingestion-token headers; and exposes the alert pagination headers. Allowed origins are the Render frontend and local Vite ports 3000/5173 on `localhost` or `127.0.0.1`.

## Local frontend integration

For the Vite UI running on the same computer, put this in the repository-root `.env.local` (ignored by Git):

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Restart Vite after changing the value:

```powershell
npm run dev
```

Open the displayed local frontend URL (normally `http://localhost:3000`) and use its backend health probe/refresh. The backend CORS allowlist includes the configured frontend origin `https://trailguard-frontend.onrender.com` and local Vite origins on ports 3000/5173. Bootstrap/login at `/api/auth` for protected analyst operations. For incident status changes without a bearer token, a long, random `TRAILGUARD_API_KEY` can be used as `X-API-Key`; never put the key in frontend code or a `VITE_` variable.

## Hosted frontend limitation and safe demo

The public Vercel/Render frontend cannot reach `localhost` on a developer's computer. No Render service has been created or deployed. Local development keeps public reads and optional ingestion-token protection by default; the Render blueprint enables authenticated reads, disables public admin bootstrap, and fails closed on ingestion until `WAZUH_INGEST_TOKEN` is configured. Do not expose the API before setting initial admin credentials and the ingest token in Render's secret settings. Review Render's current service/disk charges before deployment. Until a protected HTTPS backend is deployed and approved, demonstrate with the frontend and API on the same controlled local machine/network; otherwise leave `VITE_API_BASE_URL` unset so the UI stays in its clearly labelled demo mode.

No live Wazuh, Sysmon, or Suricata collector is started by the API. Wazuh-shaped and other sample requests are fixtures unless a separate trusted integration explicitly forwards verified sensor data. Ingestion uses deterministic rules and a provisional cold-start score until there is sufficient real or labeled training data; these scores are triage aids, not proof of malicious activity. Gemini is not used unless a server-side `GEMINI_API_KEY` is configured. Incident correlation may create/update an incident for high-confidence escalation conditions, but the API performs no blocking or containment.

## Backend test command

From the repository root:

```powershell
python -m pip install -r backend\requirements-dev.txt
python -m unittest discover -s backend\tests -v
```
