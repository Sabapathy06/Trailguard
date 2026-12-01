# TrailGuard Frontend — Day 2 Backend-Readiness Implementation

- **Project**: TrailGuard — AI-Powered Cybersecurity Monitoring & Protection
- **Sprint Scope**: Day 2 Frontend Responsibilities (Centralized API Layer, Typed Schemas, View Bindings, Loading/Empty/Error/Demo-Fallback States, Verification)
- **Constraint Check**: Day 3 features intentionally NOT started. Existing Stitch visual design, palette, routes, and components preserved.

---

## 1. Centralized API Service Layer (`/src/services/trailguardApi.ts`)

### Base URL Configuration
- Reads `import.meta.env.VITE_API_BASE_URL` cleanly via `getApiBaseUrl()` with zero hardcoded backend URLs inside views or components.
- Supports runtime override via `setRuntimeApiBaseUrl()` from the Settings screen (`SettingsView`) for testing staged FastAPI deployments without rebuilding.
- Defaults safely in `/.env.example` to `VITE_API_BASE_URL=""` (never `localhost` in production).
- Uses `AbortController` with a `2500ms` timeout in `fetchJsonWithTimeout()` so unreachable backends fail fast and trigger Demo Mode fallback without blocking the UI.

### Implemented Endpoint Functions
| Function | Method & Path | Return Contract | Fallback Behavior |
| --- | --- | --- | --- |
| `checkHealth()` | `GET /health` | `Promise<SystemStatus>` | Returns `connectionState: 'disconnected'`, `connection_status: 'disconnected'`, `service_name`, `last_updated`, `dataOrigin: 'sample'` |
| `fetchMetrics(alerts, incidents, range)` | `GET /api/metrics?range={1h\|24h\|7d}` | `Promise<ApiResult<DashboardMetrics>>` | Computes consistent metrics client-side via `computeDashboardMetrics(..., 'sample')` |
| `fetchAlerts()` | `GET /api/alerts` | `Promise<ApiResult<Alert[]>>` | Returns `INITIAL_ALERTS` with `dataOrigin: 'sample'`, `connectionState: 'disconnected'` |
| `fetchIncidents()` | `GET /api/incidents` | `Promise<ApiResult<Incident[]>>` | Returns `INITIAL_INCIDENTS` with `dataOrigin: 'sample'`, `connectionState: 'disconnected'` |
| `ingestEvent(event)` | `POST /api/events/ingest` | `Promise<ApiResult<SecurityEvent>>` | Preserves simulated event locally with `dataOrigin: 'sample'` |
| `analyzeEvent(eventId, alert?)` | `POST /api/events/{event_id}/analyze` | `Promise<ApiResult<ThreatAnalysis>>` | Falls back to `INVESTIGATION_CASES[eventId]` or deterministic heuristic dossier (`dataOrigin: 'sample'`) |

### Defensive API Payload Normalizers
Sparse JSON payloads returned by Python/FastAPI are normalized safely in `/src/services/trailguardApi.ts` before reaching React state:
- `normalizeAlertFromApi(raw, index)` — Maps `event_id`, `timestamp`, `host`, `source_tool`, `event_type`, `severity`, `description`, `raw_reference`, and fills missing UI triage attributes cleanly (`'Pending enrichment'`).
- `normalizeIncidentFromApi(raw, index)` — Maps `incident_id`, `title`, `severity`, `status`, `timestamp`, `description`, deriving `priority` (`CRITICAL P1`..`LOW P4`) and `statusLabel`.
- `normalizeMetricsFromApi(raw, fallbackAlerts, fallbackIncidents, timeRange)` — Synchronizes snake_case KPI fields (`total_events`, `total_alerts`, `critical_alerts`, `high_alerts`, `medium_alerts`, `low_alerts`) and computes SVG `donutSegments` / `timelineSeries` if omitted by the backend.

---

## 2. TypeScript Data Contracts (`/src/types/soc.ts`)

All shared Day 2 contracts are exported from `/src/types/soc.ts`:
- `SecurityEvent`: `event_id`, `timestamp`, `host`, `source_tool`, `event_type`, `severity`, `description`, `raw_reference`
- `Alert` / `AlertEvent`: Extends `SecurityEvent` with UI triage fields (`status`, `anomalyScore`, `dataOrigin`, `attributes`, `mitre`, `rawPayload`)
- `DashboardMetrics`: `total_events`, `total_alerts`, `critical_alerts`, `high_alerts`, `medium_alerts`, `low_alerts` plus chart/donut structures (`timelineSeries`, `donutSegments`, `activeIncidents`, `resolvedIncidents`, `dataOrigin`, `timeRange`, `lastUpdated`)
- `Incident`: `incident_id`, `id`, `title`, `severity`, `status`, `timestamp`, `description`, `priority`, `statusLabel`, `primaryHost`, `scope`, `timeline`, `signals`
- `SystemStatus`: `service_name`, `connection_status`, `last_updated`, `connectionState`, `apiBaseUrl`, `latencyMs`, `dataOrigin`, `message`, `lastChecked`, `tools`
- `ThreatAnalysis`: `eventId`, `host`, `severity`, `deviationScore`, `hypothesisTitle`, `narrativeParagraphs`, `playbookActions`, `telemetryRows`, `blastRadiusNodes`, `mitrePhases`

---

## 3. UI Integration & State Handling

### Centralized Synchronization (`/src/App.tsx`)
- `synchronizeFromBackend(showNotification, rangeOverride)` executes `checkHealth()`, `fetchAlerts()`, `fetchIncidents()`, and `fetchMetrics()` concurrently on mount, on manual refresh/retry, and when `SettingsView` updates `VITE_API_BASE_URL`.
- Propagates `isLoading`, `apiError`, `dataOrigin`, `systemStatus`, and `onRetry` props across `DashboardView`, `AlertsView`, `IncidentsView`, and `AiInvestigationView`.
- Preserves local analyst triage edits (alert status, incident status, simulated alerts) when the backend is offline rather than discarding user actions.

### Loading, Empty, Error & Demo-Fallback States
- **Dashboard (`DashboardView.tsx`)**:
  - Loading skeletons (`aria-label="Loading dashboard metrics"`, chart/panel skeletons) while syncing.
  - Clear disconnected banner (`FastAPI backend disconnected ... Using demo data fallback — not real security detections.`) + `Check /health` action + `DEMO · NOT LIVE` pill.
  - KPI cards and charts dynamically reflect `total_alerts`, `total_events`, `critical_alerts`, `high_alerts`, `medium_alerts`, `low_alerts`, and active/resolved incident counts across `1h`, `24h`, and `7d`.
  - Recent Security Activity displays `event_type`, `severity` badge, `description`, `event_id · host · source_tool`, and `timestamp`.
- **Alerts (`AlertsView.tsx`)**:
  - Loading table skeletons (`isLoading`), empty search/filter state with working `Reset Filters` button, explicit `status` badge (`ACTIVE`, `TRIAGED`, `FALSE POSITIVE`, `PROPOSAL STAGED`), and fallback banner with `Retry` button.
- **Incidents (`IncidentsView.tsx`)**:
  - Loading skeleton cards & dossier panel, empty incident list state, empty filter state (`Reset Filters`), explicit `incident_id`, `timestamp`, `description`, and fallback banner with `Retry` button.
- **AI Investigation (`AiInvestigationView.tsx`)**:
  - `CORRELATING...` badge during `analyzeEvent()`, non-deterministic hypothesis disclaimer, and `Retry API` button.

---

## 4. Verification Summary

All verification steps passed after the final code edit:
- **Unit Tests (`./node_modules/.bin/tsx --test tests/socAnalytics.test.ts`)**: `7/7` passing (`filterAlertsByTimeRange`, `computeDashboardMetrics` snake_case fields + empty edge case, `INITIAL_INCIDENTS` schema check, `sortAlerts`, `filterAlerts`, sparse FastAPI normalizers, and `trailguardApi` offline/unconfigured fallback including `service_name`, `connection_status`, `last_updated`).
- **Typecheck (`npm run lint` / `tsc --noEmit`)**: `0` errors.
- **Production Build (`npm run build`)**: Compiled cleanly into `/dist`.
- **Clean Install Simulation (`npm ci --dry-run`)**: Exited `0` with deduped `esbuild@0.28.2` (`0` vulnerabilities).
- **Headless Chromium E2E Verification (`http://localhost:3000`)**:
  - Desktop `1440×900` and Mobile `390×844` (`scrollWidth: 390 === innerWidth: 390`, zero horizontal overflow).
  - Zero uncaught runtime/page errors.
  - Verified time-range filter updates (`7d` → `1h`), `Check /health` retry, theme switcher (`dark` ↔ `light`), global search (`INC-2025-0891`), Alerts empty filter + `Reset Filters`, Incidents fields (`incident_id`, `timestamp`), AI Investigation `Retry API`, and navigation across all 10 views.
