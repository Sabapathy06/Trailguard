# Day 5 Frontend Implementation — TrailGuard

- **Role**: Saba – Frontend Development (Team: Cyberpunk)
- **Sprint**: Day 5 – Operations & System Views Integration
- **Repository**: `Sabapathy06/Trailguard` (`main`)
- **Constraint Check**: Preserved existing TrailGuard design system, navigation, routes, and Stitch-inspired dark SOC layout; `/backend/*` was not modified.

---

## 1. Overview of Day 5 Objectives

Day 5 focused on connecting TrailGuard's **Operations** (`IncidentsView`, `ResponseQueueView`, `LogManagementView`, `AuditTrailView`, `SimulationLabView`) and **System** (`PerformanceView`, `SettingsView`) views to the live FastAPI backend wherever supported endpoints exist, while strictly eliminating fabricated incident details, synthetic timelines/notes, hardcoded integration health counters (`6 / 6`), and misleading optimistic write actions.

Key goals completed:
1. Inspect the actual backend routes and schemas in `/backend/app/main.py` and `/backend/app/models.py` before wiring frontend data and capability states.
2. Surface truthful incident severity, status, chronological timeline events, optional ML/AI investigation status & anomaly scores, and optional analyst notes without inventing missing fields.
3. Surface real FastAPI `/health`, database connectivity, last successful sync time, sanitized API endpoint URL, and per-endpoint capability status (`connected` vs `unavailable` vs `disconnected`).
4. Gate unsupported write/mutation/SOAR actions safely in live **Read-Only Backend Mode** while preserving interactive workflows in explicit **Demo Mode**.
5. Isolate `/api/incidents` and `/api/alerts` backend failures cleanly from Demo Mode fallback fixtures and document remaining backend dependencies for downstream integration.

---

## 2. Backend Inspection Summary

Inspection of `/backend/app/main.py` and `/backend/app/models.py` verified the exact current FastAPI endpoints and response shapes:

| Endpoint | Method | Actual Backend Behavior | Frontend Day 5 Handling |
| :--- | :--- | :--- | :--- |
| `/health` | `GET` | Executes `SELECT 1` against SQLite; returns `{"status": "ok", "database": "connected"}`. | Probed by `checkHealth()`; populates connection state, DB status, latency, and `lastSuccessfulSync`. |
| `/api/alerts` | `GET` | Queries `alerts` table with `limit`, `offset`, `X-Total-Count` header, and `is_simulated` flag. | Drives Alerts, Log Management telemetry viewer, AI Investigation source events, and Dashboard KPIs. |
| `/api/incidents` | `GET` | Returns `incident_id`, `title`, `description`, `severity`, `status`, `created_at`, `updated_at`. Does **not** return `host`, `assignee`, `tactics`, `timeline`, `notes`, `recommendation`, `investigation_status`, `anomaly_score`, or `linked_event_id`. | Mapped via `normalizeIncidentFromApi()`; renders real API fields and explicitly shows `Unavailable` / unsupported notices for omitted metadata unless enriched later. |
| `/api/metrics` | `GET` | Returns aggregated event/alert/incident SQLite counts. | Synced with alerts/health checks and tracked in System endpoint matrix. |
| `/api/events/ingest` & `/api/events/ingest/wazuh` | `POST` | Validates and stores `SecurityEvent` (and Wazuh-derived `Alert`) in SQLite. | Connected cleanly from Simulation Lab live ingestion flow (`ingestLiveEventAndRefresh`). |
| `/api/events/{event_id}/analyze` | `POST` | **Not implemented** in `backend/app/main.py`. | Marked `unavailable` in `checkHealth().tools` and `buildSystemEndpointStatuses()`. |
| `/api/incidents` (`POST`/`PATCH`), `/api/incidents/{id}/notes`, `/api/soar/*`, `/api/audit` | `POST`/`PATCH`/`GET` | **Not implemented**; CORS currently restricts `allow_methods=["GET", "POST"]` and `allow_headers=["Content-Type"]`. | Mutation UI controls are disabled in live Read-Only Backend Mode and capabilities report `unavailable`. |

---

## 3. Operations View Updates

### `src/views/IncidentsView.tsx`
- Added support for **Low P4** severity filtering (`severityFilter`) and modal selection alongside Critical P1 / High P2 / Medium P3, plus distinct `'low'` severity badge styling.
- Separated **Incident Severity**, **Incident Status**, **Investigation Status** (displays `Unavailable` when omitted by backend), and **ML Anomaly Score** (displays `Unavailable` with explicit non-fabrication caption when omitted) in both the dossier header and the 4-column context grid.
- Updated left-rail incident triage cards and detail panels to avoid fabricating hosts, assignees, MITRE tactics, or SLA recommendations:
  - Missing `primaryHost` displays `"Host: Unavailable"`.
  - Missing `assignee` displays `"Assignee: Unavailable (not provided by API)"`.
  - Missing `tactics` displays `"Not provided by API"` instead of invented MITRE tags.
- Labeled the **Incident Timeline** chronologically and explicitly distinguished between `Demo Sample Timeline Reconstruction`, `Chronological Backend Event Sequence`, and `No timeline events returned by API`.
- Added a dedicated **Investigation Notes** panel rendering notes provided by the API (displaying `author` and `timestamp` only when present) or displaying honest unsupported/empty notices when the backend does not supply `notes`.
- Replaced single-switch warning banners with explicit isolation between **Backend `/api/incidents` Sync Error** (with `Retry Sync`) and **Demo Mode Fallback Active** notices.

### `src/views/OperationsViews.tsx` (`ResponseQueueView`, `LogManagementView`, `AuditTrailView`, `SimulationLabView`)
- **`ResponseQueueView`**: Replaced the hardcoded `"SOAR Bridge: CONNECTED"` and optimistic `"Approve & Execute"` controls with `"SOAR Bridge: UNAVAILABLE (READ-ONLY)"`, a Read-Only Backend Mode notice banner, and disabled execution buttons when connected to the backend (`GET /api/alerts` / `/api/incidents` are read-only; no `/api/soar/*` backend endpoint exists). Interactive `Record Dry-Run` and `Dismiss` actions remain active in Demo Mode.
- **`LogManagementView`**: Added loading skeleton cards, an inline live `apiError` banner with `Retry Alerts`, a clean zero-record backend empty state, and honest `ref:` provenance fallback when SHA-256 checksums are absent on backend alerts.
- **`AuditTrailView`**: Displays an explicit `"Client Session Ledger (/api/audit not implemented in backend)"` badge in connected mode so operators know local browser session actions are not stored in a backend audit log yet.
- **`SimulationLabView`**: Preserved existing Demo vs Live `/api/events/ingest` dual execution path while ensuring failed or read-only connected operations respect backend state.

---

## 4. System View Updates

### `src/utils/socAnalytics.ts` & `src/services/trailguardApi.ts`
- Added `sanitizeApiUrlForDisplay(rawUrl)` in `src/utils/socAnalytics.ts` to strip credentials (`username:password`), query strings, and URL fragments before displaying or storing any API base URL in `SystemStatus`.
- Added `buildSystemEndpointStatuses(...)` in `src/utils/socAnalytics.ts` to compute an authoritative per-endpoint table covering:
  - `/health`
  - `/api/alerts`
  - `/api/incidents`
  - `/api/metrics`
  - `/api/events/ingest`
  - `/api/events/{event_id}/analyze` (reported `unavailable` until Pavan/Kevin deploy ML/AI analysis)
  - `/api/incidents & /api/soar/*` (reported `unavailable` — Read-Only backend surface)
- Updated `checkHealth()` in `src/services/trailguardApi.ts` to track `lastSuccessfulSync`, `database` connectivity (`connected` / `disconnected` / `error`), `error`, sanitized `apiBaseUrl`, and 6 truthful component entries in `systemStatus.tools` instead of optimistic placeholders.

### `src/views/OperationsViews.tsx` (`PerformanceView` & `SettingsView`)
- **`PerformanceView`**:
  - Removed the hardcoded `'6 / 6'` active connector metric and replaced it with truthful summary KPIs: **Backend Health (`/health`)**, **Database Connectivity**, **Last Successful Sync**, and **Active Backend Endpoints** (`activeCount / totalCount`, e.g., `5 / 7` when FastAPI + SQLite telemetry routes are connected and ML/AI + SOAR write endpoints remain unavailable).
  - Added `isLoading` disabled/spinner state on `Check /health`, plus a `role="alert"` diagnostic error alert and `Retry Health & Sync` button when `/health` fails.
  - Added **Backend Endpoint & Capability Matrix** (`endpointStatuses`) and **Monitoring Component States** (`systemStatus.tools`) with sanitized API URL display.
- **`SettingsView`**: Added in-flight `isLoading` button feedback during backend probes and surfaced `systemStatus.error` when a probe fails.

---

## 5. Incident Detail, Timeline, and Investigation Notes Handling

In `src/types/soc.ts` and `src/services/trailguardApi.ts`:
- Extended `Incident`, `TimelineStep`, and added `IncidentNote` (`id`, `content`, `author: string | null`, `timestamp: string | null`, `rawTimestamp?: string | null`).
- `normalizeIncidentFromApi()`:
  - Parses `host` / `primaryHost`, `assignee`, `tactics`, `recommendation`, `investigation_status`, `anomaly_score`, `linked_event_id` / `linked_alert_id`, `timeline`, and `notes` (`notes` / `investigation_notes` / `analyst_notes`).
  - Sets explicit boolean presence flags (`hasPrimaryHost`, `hasAssignee`, `hasTimeline`, `hasInvestigationStatus`, `hasAnomalyScore`, `notesSupported`, `hasNotes`, `hasRecommendation`) and sets `linkedAlertId: string | null` to `null` when omitted so `"Open in AI Investigation →"` never points to a fake alert ID.
  - Normalizes `anomaly_score` (`0–1` float or `0–100` percentage) safely using `parseMlAnomalyScore()` without fabricating missing scores.
  - Parses timestamps into `timestampMs` and sorts timeline events **chronologically ascending** (`aMs - bMs`, deterministic fallback on missing timestamps) before rendering in `IncidentsView`.
  - Preserves `author` and `timestamp` on notes **only** when provided by the backend (`null` otherwise, omitting fabricated author attribution or timestamps in the UI).
  - Updated `deriveInitials()` to strip parenthesized role tags such as `(SecOps)` before computing initials (e.g., `"M. Kova (SecOps)"` -> `"MK"`).

---

## 6. Supported Actions vs Disabled / Read-Only Actions

Because `backend/app/main.py` only supports read endpoints (`GET /health`, `GET /api/alerts`, `GET /api/incidents`, `GET /api/metrics`) and ingestion (`POST /api/events/ingest`, `POST /api/events/ingest/wazuh`), Day 5 strictly enforces **Read-Only Backend Mode** when connected (`dataOrigin === 'backend'` or `incidentsOrigin === 'backend'`):

| Action | Connected Backend Mode | Demo Mode (Disconnected) |
| :--- | :--- | :--- |
| Refresh `/health`, `/api/alerts`, `/api/incidents`, `/api/metrics` | **Enabled** | **Enabled** (re-probes backend) |
| Inspect Incident Dossier, Chronological Timeline, Notes, Logs | **Enabled** | **Enabled** (labelled demo samples) |
| Open `Open in AI Investigation →` | **Enabled only when `linkedAlertId !== null`** | **Enabled** |
| `Create Manual Incident` | **Disabled (`Create Incident (Read-Only)`)** — no `POST /api/incidents` | **Enabled** (local browser session state) |
| `Mark Resolved` / `Reopen Case` | **Disabled (`Case Update Read-Only`)** — no `PATCH /api/incidents/{id}` | **Enabled** (local browser session state) |
| `Stage Playbook` / `Stage Isolation` | **Disabled (`Read-Only`)** — no `POST /api/soar/*` | **Enabled** (local browser session state) |
| SOAR Queue `Approve & Execute` / `Dismiss` | **Disabled (`Read-Only (No SOAR API)`)** — avoids fake `"EXECUTED"` status | **Enabled (`Record Dry-Run` / `Dismiss`)** |
| Simulation Lab Live Event Ingestion | **Enabled** (`POST /api/events/ingest` + refresh) | **Enabled** (local synthetic simulation) |

In `src/App.tsx`, mutation handlers (`handleCreateManualIncident`, `handleUpdateIncidentStatus`, `onDispatchPlaybook`, `onQueueIsolation`, and Response Queue handlers) also enforce an imperative read-only guard so connected backend data cannot be mutated client-side by stale callbacks.

---

## 7. State Separation (`backend` vs `sample` vs `unavailable`)

- **`src/App.tsx`**:
  - Tracks `incidentsOrigin` (`'backend' | 'sample'`), `incidentsError`, `lastSuccessfulSync`, `lastSuccessfulSyncRef`, and `endpointStatuses` independently from `alertsOrigin` (`dataOrigin`).
  - When `/health` is connected (`resHealth.connectionState === 'connected'`) and `/api/incidents` fails (e.g., HTTP `500`), `incidents` is explicitly set to `[]` and `incidentsError` displays inside `IncidentsView` rather than leaking `INITIAL_INCIDENTS` demo samples into a live backend view.
  - When `/health` is disconnected/unconfigured, `incidents` switches cleanly to `INITIAL_INCIDENTS` with clear `"Demo Mode"` indicators on Incident dossiers, System Health cards, Response Queue items, and sample Investigation Notes.
  - `lastSuccessfulSyncRef` avoids stale closure bugs in `setInterval` and `syncDashboardData` so `lastSuccessfulSync` is preserved even if a subsequent `/api/incidents` request degrades while `/health` succeeded earlier.

---

## 8. Modified Files

- `src/types/soc.ts` — Extended `TimelineStep`, `Incident`, `SystemStatus`; added `IncidentNote` and `EndpointCapabilityStatus`.
- `src/utils/socAnalytics.ts` — Added `sanitizeApiUrlForDisplay()` and `buildSystemEndpointStatuses()`.
- `src/services/trailguardApi.ts` — Updated `checkHealth()`, `fetchIncidents()`, `deriveInitials()`, and `normalizeIncidentFromApi()` (including zero-fabrication flags, chronological timeline sorting, and optional note normalization).
- `src/data/mockSocData.ts` — Enriched `INITIAL_INCIDENTS` demo dossiers with clearly sample-scoped `investigationStatus`, `anomalyScore`, and sample investigation `notes`.
- `src/views/IncidentsView.tsx` — Connected live incident rendering, honest `Unavailable` fallback markers, chronological timeline labels, Investigation Notes panel, `/api/incidents` error isolation, Low P4 severity option, and Read-Only Backend Mode gating.
- `src/views/OperationsViews.tsx` — Updated `PerformanceView` (real backend/DB health, sync timestamp, endpoint matrix, capability cards), `ResponseQueueView` (disabled read-only SOAR controls), `LogManagementView` (loading/error/empty states + raw ref fallback), `AuditTrailView` (local session ledger disclosure), and `SettingsView` (probe loading & error state).
- `src/App.tsx` — Added `incidentsOrigin`, `incidentsError`, `lastSuccessfulSync` tracking, `endpointStatuses`, `/api/incidents` error isolation, and imperative Read-Only guards across Operations/System handlers.
- `tests/socAnalytics.test.ts` — Added Day 5 unit and mocked HTTP contract tests (`#17` and `#18`) covering `normalizeIncidentFromApi`, timeline sorting, notes normalization, `fetchIncidents` HTTP `500`/recovery, `sanitizeApiUrlForDisplay`, and `buildSystemEndpointStatuses`.
- `docs/DAY5_FRONTEND_IMPLEMENTATION.md` — Created this Day 5 technical report.

---

## 9. Verification Results

> **Scope Disclosure**: Static type checks, production bundling, Node unit/HTTP contract tests, and headless Chromium browser UI/network flows were verified against local `http.createServer` and Playwright HTTP route mocks (`http://127.0.0.1:8899`). Pavan's externally hosted Render backend URL was **not** live-tested in this environment.

1. **Unit & Mock FastAPI Contract Tests (`npx --yes tsx --test tests/socAnalytics.test.ts`)**:
   - Result: **Passed (`18 / 18` tests passing)**, including Day 5 tests verifying zero fabrication on minimal `backend/app/main.py` `/api/incidents` records, ascending chronological timeline sorting, optional `author`/`timestamp` preservation on notes, `deriveInitials("M. Kova (SecOps)") === "MK"`, HTTP `500` error reporting + recovery, `sanitizeApiUrlForDisplay`, and `buildSystemEndpointStatuses`.
2. **TypeScript Type Check (`npm run lint` -> `tsc --noEmit`) & Applet Lint (`lint_applet`)**:
   - Result: **Passed (`0` errors)**.
3. **Production Build (`npm run build` / `compile_applet`)**:
   - Result: **Passed** cleanly (`vite build`).
4. **Headless Browser Verification (`playwright-cli` Chromium at `http://localhost:3000`)**:
   - **Demo Mode**: Verified `Incidents` and `Performance` (System Health) render Demo Mode disclosures, sample timelines/notes, and `Unconfigured / Offline` endpoint states without runtime errors.
   - **Live Mocked Backend Mode (`http://127.0.0.1:8899`)**:
     - `Performance` rendered `Backend Health: connected`, `Database: connected`, `Active Backend Endpoints: 5 / 7`, `UNAVAILABLE` badges on ML/AI & SOAR write endpoints, and clean visual layout (`day5_system_health.png`).
     - `Response Queue` rendered `SOAR Bridge: UNAVAILABLE (READ-ONLY)` with execution buttons disabled.
     - `Log Management` and `Audit Trail` rendered live backend records and explicit `Client Session Ledger` status.
     - `Incidents` rendered enriched backend incident `INC-LIVE-1` (`prod-auth-01`, `M. Kova (SecOps)`, chronological timeline order, investigation notes with and without metadata, disabled read-only mutation buttons) and minimal backend incident `INC-PAVAN-2` (`Host: Unavailable`, `Assignee: Unavailable (not provided by API)`, `No timeline events returned by API`, disabled `Open in AI Investigation →`).
   - **Error Isolation & Retry**: Verified `/api/incidents` HTTP `500` cleared incident cards to `[]`, showed `"Unable to load backend incidents"` + `"Retry Sync"`, and recovered cleanly when the mocked endpoint returned `200 OK`.
   - **Mobile Responsiveness (`390×844`)**: Verified `Incidents` and `Performance` layouts with `0` horizontal overflow and `0` uncaught runtime errors.

---

## 10. Remaining Backend Dependencies

To unlock the remaining read-only or `unavailable` operational features in Day 6/Day 7 without frontend redesign:
1. **`GET /api/incidents` Enrichment (Pavan)**: Optionally include `host`, `assignee`, `tactics`, `recommendation`, `linked_event_id`, `timeline[]`, `notes[]`, `investigation_status`, and `anomaly_score` from correlated tables/ML output.
2. **Incident Write & Note Endpoints (Pavan)**: Add `POST /api/incidents`, `PATCH /api/incidents/{incident_id}`, and `POST /api/incidents/{incident_id}/notes` (and allow `PATCH`, `DELETE`, `Authorization` headers in FastAPI CORS config).
3. **ML/AI Analysis Endpoint (Pavan + Kevin)**: Add `POST /api/events/{event_id}/analyze` so Day 4/Day 5 dossier links and `System Health` transition from `unavailable` to `connected`.
4. **SOAR & Backend Audit Endpoints (Pavan + Team)**: Add server-backed `POST /api/soar/*` playbook/isolation execution and `GET /api/audit` persistent audit log endpoints before removing Read-Only guards.

---

## 11. Limitations & Honest Constraints

- **No Persistent Incident Writes**: Creating incidents, updating `resolved`/`open` status, adding analyst notes, or approving SOAR actions against a live backend remains intentionally disabled (`Read-Only Backend Mode`) because FastAPI has no write routes for incidents/SOAR yet.
- **Session-Only Audit Ledger**: `AuditTrailView` still tracks browser-session actions locally until `GET /api/audit` exists on the backend.
- **Mocked Live Verification Only**: Because no external deployed FastAPI instance URL was configured or reachable during this task, live backend behavior was verified against local `http.createServer` and Playwright HTTP mocks matching `backend/app/main.py` schemas.

---

## 12. Next Steps / Readiness for Review

- Frontend Day 5 changes are ready for team code review (`Sabapathy06/Trailguard`, branch `main`).
- Do **not** merge/deploy as end-to-end live-complete until Pavan configures `VITE_API_BASE_URL` on Render and verifies real FastAPI `/health`, `/api/alerts`, and `/api/incidents` responses in staging.
- Ready to begin **Day 6** once reviewed and backend Day 5/Day 6 endpoints are confirmed.
