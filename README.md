# TrailGuard

## Project description

TrailGuard is a security operations center (SOC) web application that helps analysts review and investigate security events from monitored computers and networks. A telemetry source such as Wazuh sends its events to TrailGuard's FastAPI backend. The backend validates and standardizes each event, stores it, evaluates it with deterministic detection rules, and correlates related activity. The React dashboard then gives analysts a central place to view alerts, examine investigations, track incidents, and record decisions.

TrailGuard supports an analyst workflow rather than replacing security sensors. Its rules and anomaly scores help prioritize review; they are not proof that an event is malicious. Investigation uses local evidence-based analysis by default and can use Gemini only when a server-side key is configured. Active response supports non-disruptive Tier-1 logging/watchlist actions and approval-gated Tier-2 containment proposals (dry-run by default; live Wazuh execution only when explicitly configured on the backend).

## Main capabilities

- **Telemetry ingestion:** Accept Wazuh alerts and supported normalized or source-specific event payloads through the API.
- **Normalization and storage:** Standardize fields such as event ID, UTC timestamp, host, source tool, event type, severity, description, and raw-event reference; persist accepted records in SQLite or PostgreSQL (the frontend dynamically displays the active engine reported by `/health.database_backend`).
- **Detection and prioritization:** Apply 10 MITRE ATT&CK-mapped deterministic detection rules, calculate anomaly scores when possible, and correlate related activity into incident records.
- **Analyst investigation:** Review evidence, recommendations, event relationships, and incident timelines; update supported triage fields and add analyst notes.
- **Real-time updates:** Subscribe to Server-Sent Events (`GET /api/stream`) with a Bearer `Authorization` header (never query strings) and graceful fallback to polling.
- **Access control and accountability:** Protect analyst/admin operations with role-based authentication and record supported actions in the audit log.
- **Tiered active response (SOAR):** Separate Tier-1 automatic non-disruptive actions from Tier-2 human-approved reversible containment. Live execution, high-risk approvals, and rollbacks require Admin confirmation in the UI.

## How it works

```text
Authorized endpoint -> Wazuh agent -> Wazuh manager/rules
  -> trusted forwarder -> TrailGuard API -> normalized/stored events
  -> detection and correlation -> analyst dashboard
```

The Wazuh adapter accepts one Wazuh alert JSON object at `POST /api/events/ingest/wazuh`. In production, send it over HTTPS with the `X-Ingest-Token` header. Keep the matching `WAZUH_INGEST_TOKEN` in Render's secret settings and on the trusted forwarder only; never put it in frontend code or a `VITE_` variable. The adapter's input fields, normalization, severity mapping, validation, and response behavior are documented in [backend/README.md](backend/README.md).

## Scope and data behavior

- The backend does not monitor computers or websites by itself. A trusted telemetry source must be installed/configured separately and send events to its ingestion API.
- Wazuh rules decide which activities become Wazuh alerts. TrailGuard can store an accepted Wazuh event, but only creates a TrailGuard alert when its detection engine finds a match; not every event becomes an alert.
- The frontend displays records returned by the backend and shows empty/unavailable states when no live data is available. Production presentation data is not seeded from demo fixtures; tests use synthetic fixtures only.
- TrailGuard does not scan websites, collect endpoint logs on its own, or send email/SMS notifications. Website or endpoint telemetry must first be collected by an authorized logging/security product and forwarded through a supported adapter.
- Active response runs in dry-run mode unless live Wazuh Active Response is configured on the backend; allowlisted targets and Admin confirmation protect containment and rollback operations.
- Resilience benchmark results distinguish measured automated pipeline metrics from estimated manual-triage assumptions.

## Frontend routes (9)

1. **Dashboard** (`dashboard`) — Security overview, dynamic pipeline stages, and compact live capability matrix.
2. **Threat Detection / Alerts** (`threat-detection`) — Paginated alerts with triage updates and filtering.
3. **Incidents** (`incidents`) — Correlated incidents, timeline, severity, and analyst notes.
4. **AI Investigation** (`ai-investigation`) — Evidence synthesis, recommendations, and hybrid analysis details.
5. **Response Queue** (`response-queue`) — Tier-1 automatic vs Tier-2 approval-gated SOAR queue, dry-run/live status, allowlists, Admin-only Approve/Reject/Rollback, and confirmation modal.
6. **Log Management** (`log-management`) — Searchable, filterable, paginated event and log viewer (`25` per page).
7. **Performance / System Health** (`performance`) — Active database backend, 10-capability status panel, and resilience benchmark runner.
8. **Audit Trail** (`audit-trail`) — Searchable, outcome-filtered audit log (Analyst/Admin).
9. **Settings** (`settings`) — Backend base URL (`VITE_API_BASE_URL`), authentication session, RBAC permissions matrix, and Admin-only ML training trigger.

## Real-time SSE states

The header displays the live stream lifecycle using `GET /api/stream`:

- **SSE Live** — Connected and receiving real-time events via Bearer `Authorization` header.
- **Reconnecting** — Temporary drop; retrying with bounded exponential backoff (`2s -> 4s -> 8s -> 15s`).
- **Polling fallback** — Stream endpoint unavailable (`403`/`404`/`405`); falling back to periodic polling without retry spam.
- **Disconnected** — Backend unreachable or session expired (`401` stops reconnects and prompts sign-in).

## Role-based access control (RBAC)

UI controls mirror backend enforcement in `backend/app/main.py`:

| Capability / Action | Unauthenticated / Viewer | Analyst | Admin |
| --- | --- | --- | --- |
| View dashboard, alerts, incidents, logs, health | Read-only (when public) | Allowed | Allowed |
| Triage alerts (`PATCH /api/alerts/{id}`) & incident notes (`POST /api/incidents/{id}/notes`) | Locked | Allowed | Allowed |
| View SOAR queue & create proposals (`GET /api/soar/queue`, `POST /api/soar/proposals`) | Locked | Allowed | Allowed |
| View audit trail (`GET /api/audit`) & run scenarios/benchmarks | Locked | Allowed | Allowed |
| Approve, reject, or rollback SOAR actions (`POST /api/soar/{id}/approve|reject|rollback`) | Locked | Locked | Allowed |
| Train anomaly model (`POST /api/ml/train`) & create users (`POST /api/users`) | Locked | Locked | Allowed |

## Local development

### Start the backend

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt -r backend\requirements-dev.txt
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

On macOS/Linux, activate the environment with `source .venv/bin/activate`.

### Start the frontend

In another terminal:

```powershell
npm ci
```

Create a repository-root `.env.local` file:

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Then run:

```powershell
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:3000`). You can also set the backend base URL in **Settings**. Restart Vite after changing `.env.local`.

## Render deployment

The root [`render.yaml`](render.yaml) Blueprint defines a free Python FastAPI service (`trailguard-fastapi`) and a static frontend (`trailguard-frontend`). Sync/create the Blueprint in Render and configure these server-side values in the Render dashboard:

- `AUTH_ADMIN_USERNAME` and `AUTH_ADMIN_PASSWORD` for the initial administrator.
- `WAZUH_INGEST_TOKEN` for the trusted telemetry forwarder.
- `AUTH_SECRET` is generated by Render and should remain stable.
- `GEMINI_API_KEY` is optional; without it, investigation uses local evidence synthesis.

The frontend is configured to use `https://trailguard-fastapi.onrender.com`. Verify `GET /health` returns HTTP 200 before connecting a telemetry source, and sign in to the app for protected analyst operations. See the [deployment guide](docs/DEPLOYMENT_GUIDE.md) for the full setup.

**Free-tier & persistence limitation:** Free services have cold starts and no persistent disk. When using SQLite on ephemeral storage, records and model files may be lost after a restart, redeploy, or spin-down. Configure PostgreSQL via `DATABASE_URL` for durable incident history.

## API overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Check API and database availability. |
| `POST` | `/api/events/ingest/wazuh` | Normalize and ingest one Wazuh alert. |
| `POST` | `/api/events/ingest` | Ingest a normalized event. |
| `GET` | `/api/alerts?limit=50&offset=0` | Read a paginated alert list. |
| `GET` | `/api/incidents` | Read stored incidents. |
| `GET` | `/api/metrics` | Read event, alert, and incident counts. |

The API also supports SSE streaming (`/api/stream`), authentication, incident management, anomaly scoring, Tier-1/Tier-2 SOAR response queues, audit logs (`/api/audit`), scenarios, and benchmarking. See the backend README and [Day 7 runbook](docs/DAY7_BACKEND_DEMO.md) for endpoint details and limitations.

## Known limitations

- **Frontend/backend separation:** The frontend shows honest disconnected/empty states when `VITE_API_BASE_URL` is unreachable or blocks CORS.
- **Forwarder header mismatch (docs):** `docs/active-response/forward-sysmon-suricata.py` currently sends `X-TrailGuard-Ingest-Token`, whereas `backend/app/auth.py` checks `X-Ingest-Token`, `X-Wazuh-Token`, or `Authorization: Bearer <token>`.
- **Live E2E dependency:** Full live verification requires a running FastAPI backend with PostgreSQL/Wazuh credentials configured.

## Verification

```powershell
npm run lint   # TypeScript check (tsc --noEmit)
npm test       # 32 unit & SSE contract tests
npm run build  # Production Vite build
python -m unittest discover -s backend\tests -v
```

## Project documentation

- [Backend setup and API contract](backend/README.md)
- [Deployment guide](docs/DEPLOYMENT_GUIDE.md)
- [Backend demo runbook](docs/DAY7_BACKEND_DEMO.md)
- [API integration handoff](docs/API_INTEGRATION_HANDOFF.md)
