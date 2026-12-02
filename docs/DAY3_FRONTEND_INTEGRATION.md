# TrailGuard Frontend — Day 3 FastAPI Backend Integration

- **Project**: TrailGuard — AI-Powered Cybersecurity Monitoring & Protection
- **Sprint Scope**: Day 3 Frontend–Backend Integration (`SABA – FRONTEND DEVELOPMENT`)
- **Backend Reference Inspected (Untouched)**: `/backend/app/main.py`, `/backend/app/models.py`, `/backend/app/database.py`, `/backend/app/sample_data.py`, `/backend/tests/test_api.py`
- **Target Feature Branch**: `feature/day3-backend-frontend-integration` (preserving `main` and `/backend/*`)

---

## 1. Integrated Endpoints & Contract Alignment

All backend calls read `VITE_API_BASE_URL` via `getApiBaseUrl()` in `/src/services/trailguardApi.ts` (or runtime override from `SettingsView` without modifying `/.env.example`, which stays `VITE_API_BASE_URL=""`).

| Endpoint | Method | Backend Payload Observed (`/backend/app/main.py`) | Frontend Normalizer & State Binding |
| --- | --- | --- | --- |
| `/health` | `GET` | `{"status": "ok", "database": "connected"}` | `checkHealth()` checks `status !== "error"`, surfaces `database` state in `SystemStatus`, updates `Monitoring Status` (`SQLite Telemetry Store`), and falls back cleanly to demo mode when unreachable. |
| `/api/metrics` | `GET` | `{"total_events", "total_alerts", "critical_alerts", "high_alerts", "medium_alerts", "low_alerts", "active_incidents", "resolved_incidents", "total_incidents"}` | `normalizeMetricsFromApi()` maps all snake_case counts (preserving `0` values safely) and computes SVG `timelineSeries` & `donutSegments` from backend alerts when time-series arrays are absent. |
| `/api/alerts` | `GET` | `[{ alert_id, event_id, title, severity, description, status, created_at, isSimulated \| is_simulated }]` | `normalizeAlertFromApi()` maps `created_at` → `timestamp` (UTC) & `relativeTime`, `status: "open"` → `'active'`, `isSimulated ?? is_simulated ?? description.startsWith('SYNTHETIC SAMPLE ONLY')`, avoids fabricating `anomalyScore` (`hasAnomalyScore: false`, rendered as `Unscored`), and handles missing `host`/`source_tool`/`raw_reference` cleanly. |
| `/api/incidents` | `GET` | `[{ incident_id, title, description, severity, status, created_at, updated_at }]` | `normalizeIncidentFromApi()` maps `created_at`/`updated_at`, derives `priority` & `statusLabel`, and renders clean empty placeholders when nested `timeline` or `signals` arrays are absent. |
| `/api/events/ingest` | `POST` | Validates `SecurityEvent` (`timestamp` timezone-aware ISO, `source_tool: "Wazuh" \| "Sysmon" \| "Suricata"`); returns `201`, `409 duplicate_event`, or `422 validation_error` | `ingestEvent()` & `App.tsx` send timezone-aware ISO UTC timestamps (`...Z`), map simulator sources into `Wazuh \| Sysmon \| Suricata`, parse FastAPI `{"status":"error","error":{"code","message"}}`, and re-sync backend telemetry after `201` responses. |

---

## 2. Normalization, Edge Cases & Error / Empty / Demo States

- **CORS-Safe GET Requests**: `fetchJsonWithTimeout()` omits `Content-Type` on `GET` requests without a body to avoid unnecessary CORS preflight overhead.
- **Collection Wrappers & Deduplication**: `unwrapCollection()` handles raw arrays as well as `{ items | alerts | incidents | data }` wrapper objects, while `deduplicateByKey()` prevents duplicate `event_id` or `incident_id` collisions in React state.
- **Malformed/Missing Values**: Null or unexpected severity strings fall back safely to `'medium'`; invalid or null timestamps render `'Invalid timestamp'` / `'Unknown'` without throwing; `anomaliesScored` excludes unscored backend alerts (`hasAnomalyScore === false`).
- **Real Timestamp Filtering**: `filterAlertsByTimeRange()` evaluates real ISO timestamp age for `backend` alerts across `1h`, `24h`, and `7d`, while preserving deterministic relative slicing for static `sample` demo records.
- **Partial Error & Empty Array Safety**:
  - `App.tsx` isolates `effectiveAlerts` and `effectiveIncidents` by `dataOrigin === 'backend'` so failed sub-endpoints never mix sample counts into backend metrics, and displays a partial-error warning banner on `DashboardView`.
  - `DashboardView`, `AlertsView`, and `IncidentsView` render distinct empty-state UX when the backend connects and returns `[]` (`"No security alerts reported by the backend"` + `Refresh Alerts` / `Simulate Ingest`) versus filter mismatches (`"No telemetry events match current filters"` + `Reset Filters`).

---

## 3. Verification Results

- **Unit & FastAPI Contract Integration Tests (`./node_modules/.bin/tsx --test tests/socAnalytics.test.ts`)**: `11/11` passing (includes an ephemeral `node:http` server implementing FastAPI JSON shapes, duplicate `409` conflict, `422` validation error, global search `event_id` resolution, strict `HTTP 201` post-ingest refresh without alert fabrication, partial refresh errors, and unconfigured/unreachable Demo Mode fallback).
- **TypeScript Typecheck (`npm run lint` / `tsc --noEmit`)**: `0` errors.
- **Production Build (`npm run build`)**: Compiled cleanly into `/dist`.
- **Headless Chromium E2E Verification (`http://localhost:3000`, `1440×900` & `390×844`)**:
  - Verified disconnected demo fallback (`DEMO · NOT LIVE`, sample telemetry preserved, never labelled as live).
  - Verified FastAPI contract flow via Playwright `page.route` interception (since `fastapi`/`uvicorn` are not installed in this container and no public backend URL is hosted yet): `LIVE BACKEND` badge, KPI aggregation, Recent Security Activity hydration, `AlertsView` title/badge layout + `Unscored` indicator, global search selecting backend alert by `event_id` (`SAMPLE-EVT-001`) into AI Investigation, `POST /api/events/ingest` (`HTTP 201`) refreshing `/api/alerts` + `/api/metrics` without fabricating a local alert, empty `[]` array state, HTTP `500` partial error handling on `/api/incidents`, and zero horizontal overflow on `390×844` mobile viewports.

---

## 4. Open Backend / Environment Dependencies (Not Modified in `/backend`)

1. **Hosted Backend URL (`VITE_API_BASE_URL`)**: The backend repository files (including `"https://trailguard-frontend.onrender.com"` in `/backend/app/main.py` CORS `allow_origins`) are present locally, but no public HTTPS FastAPI URL is deployed yet for Render environment configuration.
2. **Alert Metadata Join (`GET /api/alerts`)**: Backend `GET /api/alerts` currently omits `host`, `source_tool`, `event_type`, and `raw_reference` (which are stored on `security_events`). The frontend renders non-misleading defaults (`Unattributed host`, `TrailGuard Backend`) and will automatically display real host/tool values once the backend joins those fields.
3. **Alert Generation & Range Filtering**: `POST /api/events/ingest` currently stores events in `security_events` without automatically generating rows in `alerts`, and `GET /api/metrics` does not yet filter counts by `?range=`.
4. **Sandbox Environment & Git**: `python3` in this sandbox lacks `pip`/`fastapi`/`uvicorn`, and `.git` is not initialized in this container workspace, so changes have not yet been committed or pushed to GitHub (`feature/day3-frontend-fixes` / `main`) or deployed on Render.

---

## 5. Day 3 Audit Fixes Applied

### Issue 1 — Global Search Alert ID Mapping (`/src/components/TopHeader.tsx`)
- Exported `SearchResultItem` and `buildGlobalSearchResults(query, alerts, incidents)`.
- Updated alert search matching to index both `a.event_id` and `a.alert_id` (and incident matching to index `inc.incident_id`), while mapping alert result `id` to `a.event_id` instead of `a.id` (`alert_id`).
- Selecting a backend alert (`SAMPLE-ALT-001` -> `SAMPLE-EVT-001`) or sample alert (`EVT-92810-TG`) from Global Search passes the expected `event_id` into `onInspectAlert`, opening the corresponding event in AI Investigation.

### Issue 2 — Post-Ingest Refresh & Error Handling (`/src/services/trailguardApi.ts`, `/src/App.tsx`)
- Updated `ingestEvent()` to enforce `res.status === 201` (rejecting non-201 codes) and surface `statusCode` on `ApiResult`.
- Added `ingestLiveEventAndRefresh(event, { currentIncidents, timeRange })` in `/src/services/trailguardApi.ts` to verify `HTTP 201` before calling `fetchAlerts()` and `fetchMetrics()` in parallel, keeping backend telemetry strictly separate from sample data and returning structured `error` / `refreshError` states.
- Updated `handleSimulateIngest()` in `/src/App.tsx`:
  - **Live Backend Mode (`systemStatus.connectionState === 'connected'`)**: Removed optimistic local `newAlert` fabrication. Uses monotonic `simSeqRef` for distinct simulated `event_id`s, awaits `ingestLiveEventAndRefresh`, updates `alerts` and `backendMetrics` exclusively from refreshed backend endpoints on `HTTP 201`, reports accurately when the backend stores an event without generating an alert, and leaves existing state untouched on failed ingest (`409` / `422` / network error).
  - **Demo Mode (`systemStatus.connectionState !== 'connected'`)**: Preserved local demo simulation (`dataOrigin: 'sample'`, deduplicated by `event_id`).

