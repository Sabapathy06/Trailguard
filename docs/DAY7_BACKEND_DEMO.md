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
| `POST /api/events/ingest` | Store one normalized event; `201`, duplicate ID `409`, invalid payload `422`. Does not automatically create an alert. |
| `POST /api/events/ingest/wazuh` | Accept one Wazuh alert object; atomically store normalized event and linked open alert; duplicate `409`, invalid payload `422`. This is an HTTP adapter, not an automatic Wazuh collector. |
| `GET /api/alerts?limit=50&offset=0` | Plain JSON array (frontend-compatible); `limit` range 1–100, offset non-negative. `X-Total-Count`, `X-Limit`, and `X-Offset` carry page metadata. |
| `GET /api/incidents` | Plain array of stored incidents. |
| `POST /api/incidents` | Create an incident and optionally link existing `alert_ids` and `event_ids`; invalid or missing associations are rejected. |
| `GET /api/incidents/{incident_id}` | Incident details, linked alert/event IDs, and status history. |
| `PATCH /api/incidents/{incident_id}` | Update title, description, severity, and/or status. Status updates require `X-API-Key` matching the backend's `TRAILGUARD_API_KEY`; missing server configuration disables status updates with `503`, missing/incorrect key returns `401`. |
| `POST /api/events/{event_id}/analyze` | Persist a local rule-based severity-priority score and explanation; not an ML score or attack confirmation. |
| `GET /api/events/{event_id}/analysis` | Retrieve the stored analysis. |
| `GET /api/metrics` | Dashboard event, alert, and incident counts. |

Errors use a structured object shaped as `{"status":"error","error":{"code":"...","message":"..."}}`; validation errors may include `details`.

The browser CORS policy allows `GET`, `POST`, and `PATCH`; request headers `Content-Type` and `X-API-Key`; and exposes the alert pagination headers. Allowed origins are the Render frontend and local Vite ports 3000/5173 on `localhost` or `127.0.0.1`.

## Local frontend integration

For the Vite UI running on the same computer, put this in the repository-root `.env.local` (ignored by Git):

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Restart Vite after changing the value:

```powershell
npm run dev
```

Open the displayed local frontend URL (normally `http://localhost:3000`) and use its backend health probe/refresh. The backend CORS allowlist includes the configured frontend origin `https://trailguard-frontend.onrender.com` and local Vite origins on ports 3000/5173. For authenticated incident status changes, configure a long, random `TRAILGUARD_API_KEY` in the backend process environment and send it as `X-API-Key`; never put the key in frontend code or a `VITE_` variable.

## Hosted frontend limitation and safe demo

The public Vercel/Render frontend cannot reach `localhost` on a developer's computer. This repository does not configure or deploy a public HTTPS backend, and the API's event-ingestion and read endpoints do not currently require authentication. Do not bind the backend to a public interface or expose it to the internet as-is. Until a protected HTTPS backend is deployed and approved, demonstrate with the frontend and API on the same controlled local machine/network; otherwise leave `VITE_API_BASE_URL` unset so the UI stays in its clearly labelled demo mode.

No live Wazuh, Sysmon, or Suricata collector is started by the API. Wazuh-shaped and other sample requests are fixtures unless a separate trusted integration explicitly forwards verified sensor data.

## Backend test command

From the repository root:

```powershell
python -m pip install -r backend\requirements-dev.txt
python -m unittest discover -s backend\tests -v
```
