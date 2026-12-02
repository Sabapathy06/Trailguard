# TrailGuard — Security Alerts & Recent Activity Backend Integration

- **Role**: Frontend Development (`SABA`)
- **Backend Reference Inspected (Unmodified)**: `/backend/app/main.py`, `/backend/app/models.py`, `/backend/app/database.py`, `/backend/app/sample_data.py`, `/backend/README.md`
- **API Base Configuration**: `VITE_API_BASE_URL` via `getApiBaseUrl()` in `/src/services/trailguardApi.ts` (no hardcoded `localhost` URLs in production code; `/.env.example` remains `VITE_API_BASE_URL=""` for Demo Mode fallback).

---

## 1. Components & Files Updated

| File | Purpose of Update |
| --- | --- |
| `/src/types/soc.ts` | Added optional metadata flags (`apiStatus`, `hasHost`, `hasSourceTool`, `hasRawReference`) on `Alert` so UI components know whether optional event-join fields came from the backend or were omitted. |
| `/src/services/trailguardApi.ts` | Updated `fetchAlerts()` to parse `X-Total-Count` response headers into `ApiResult.totalCount` and updated `normalizeAlertFromApi()` to map all fields returned by `GET /api/alerts` without fabricating unavailable `source_tool`, `raw_reference`, or forensic attributes. |
| `/src/utils/socAnalytics.ts` | Updated `filterAlerts()` so alert search queries match `alert_id` in addition to `event_id`, `title`, `description`, `host`, `source_tool`, and `raw_reference`. |
| `/src/App.tsx` | Added endpoint-specific `alertsError`, `alertsOrigin`, and `alertsTotalCount` state. When `/health` is connected and `/api/alerts` fails, live state is kept isolated from `INITIAL_ALERTS` (no sample data mixing) so Error + Retry renders cleanly; Demo Mode remains separate when unconfigured or offline. |
| `/src/views/DashboardView.tsx` | Connected the **Recent security activity** panel to `GET /api/alerts` state with Loading, Empty, Error + Retry, and Success UI states, displaying real status badges (`open` → `OPEN`), `alert_id`/`event_id`, description, UTC + relative timestamps, and explicit unavailable labels for omitted fields. |
| `/src/views/AlertsView.tsx` | Connected **Security Alerts & Detection Stream** to `GET /api/alerts` with Loading, Empty, Error + Retry, and Success states; displays `alert_id` + `event_id`, `title`/`event_type`, `severity`, `created_at` UTC timestamp, backend `status`, and `Host unavailable` / `Source unavailable` when omitted; preserves quick actions, sorting, filtering, CSV export, and pagination. |
| `/tests/socAnalytics.test.ts` | Added unit & HTTP contract server tests covering alert normalization without fabricated fields, `alert_id` filtering, `X-Total-Count` header parsing, empty `[]` responses, HTTP `500` error handling, and retry recovery. |

---

## 2. APIs Connected

| Endpoint | Method | Usage in Security Alerts & Recent Activity |
| --- | --- | --- |
| `/health` | `GET` | Probes FastAPI availability and SQLite connection state (`status`, `database`). |
| `/api/alerts` | `GET` | Supplies alert & recent activity records ordered by `created_at DESC, alert_id` along with `X-Total-Count` pagination header. |
| `/api/metrics?range=...` | `GET` | Supplies aggregate event, alert, and incident counts for the Dashboard summary cards. |
| `/api/events/ingest` | `POST` | Sends simulated `SecurityEvent` telemetry and verifies `HTTP 201` before refreshing `/api/alerts` and `/api/metrics`. |

*(Note: `POST /api/events/ingest/wazuh` exists on the backend for trusted external Wazuh alert ingestion and persists rows that appear in `GET /api/alerts`.)*

---

## 3. Fields Successfully Mapped

### Returned by `GET /api/alerts` (`backend/app/models.py` / `backend/app/main.py`)
| Backend Field | Mapped Frontend Field & Display |
| --- | --- |
| `alert_id` | `alert.alert_id` & `alert.id` — shown in Alerts table ID column, Recent Activity metadata line, and searchable in Global Search & Alerts filter. |
| `event_id` | `alert.event_id` — shown in Alerts table & Recent Activity; passed to AI Investigation (`onInspectAlert`). |
| `title` | `alert.title` & `alert.event_type` fallback — displayed as primary event/alert headline in both views. |
| `severity` | `alert.severity` (`low` \| `medium` \| `high` \| `critical`) — rendered in severity pills, sorting, and filtering. |
| `description` | `alert.description` — displayed directly in both Security Alerts rows and Recent Security Activity cards. |
| `status` | `alert.apiStatus` + normalized internal `alert.status` — displays exact backend status (e.g. `OPEN`) while preserving UI triage actions. |
| `created_at` | `alert.timestamp` (formatted `YYYY-MM-DD HH:mm:ss UTC`) and `alert.relativeTime` (`Just now`, `4m ago`, etc.) — used in display and time-window filtering. |
| `isSimulated` / `is_simulated` | `alert.isSimulated` — drives `SIMULATED` badge and Simulation Events tab filtering. |
| `X-Total-Count` header | `ApiResult.totalCount` / `alertsTotalCount` — surfaced in Alerts KPI card when backend total exceeds loaded page size. |

---

## 4. UI States Verified (Loading, Empty, Error + Retry, Success, Demo Mode)

- **Loading**: `DashboardView` Recent Security Activity renders `aria-busy="true"` skeleton cards and `AlertsView` renders `aria-busy="true"` table skeleton rows and `"—"` KPI placeholder while fetching.
- **Empty (`[]`)**: `AlertsView` renders `"No security alerts reported by the backend"` with `Refresh Alerts` and `Simulate Ingest` actions; `DashboardView` Recent Security Activity renders `"No recent security activity returned by the backend (/api/alerts)."` with `Refresh activity`.
- **Error & Retry (HTTP `500` / network failure)**: Both `AlertsView` (`"Unable to load security alerts from backend"` + `Retry Alerts`) and `DashboardView` Recent Security Activity (`"Unable to load recent security activity"` + `Retry Activity`) display user-friendly error messages and recover cleanly upon clicking Retry when `/api/alerts` succeeds. When `/health` is connected and `/api/alerts` fails, demo alerts are **not** mixed into live state.
- **Success**: Verified rendering of backend-shaped Wazuh & synthetic alerts (`WAZUH-ALERT-1774600000.123`, `SAMPLE-ALT-001`), real `OPEN` status, UTC timestamps, and honest `"Host unavailable"` / `"Source unavailable"` placeholders.
- **Demo Mode (`VITE_API_BASE_URL` unset)**: Clearly labelled `DEMO · NOT LIVE`, `Demo Data Fallback`, and `Demo Sample Stream`, completely separated from backend live mode.

---

## 5. Backend Fields & Endpoints Still Unavailable (Pending Backend Team)

1. **`GET /api/alerts` missing `security_events` join fields**: Backend `GET /api/alerts` queries only `alerts` (`alert_id, event_id, title, severity, description, status, created_at`) and omits `host`, `source_tool`, `event_type`, and `raw_reference` stored in `security_events`. Frontend displays `"Host unavailable"` / `"Source unavailable"` / `"Ref unavailable"` and will map those fields automatically once joined.
2. **No `GET /api/events` or `GET /api/activity` endpoint**: Raw normalized event history from `security_events` (such as events ingested via `POST /api/events/ingest` that do not create `alerts`) is not exposed via a list endpoint; Recent Security Activity therefore uses `GET /api/alerts`.
3. **No backend alert mutation / SOAR execution endpoint**: `PATCH`/`POST` endpoints to persist `triaged` / `false_positive` status or execute SOAR actions do not exist yet; quick actions stage proposals locally in the frontend session.
4. **No forensic enrichment / AI investigation endpoint**: `originIp`, `userTarget`, `targetProcess`, `spawnedChild`, `sessionTty`, `sha256`, `anomalyScore`, and `/api/events/{id}/analyze` are not returned by `/api/alerts`.
5. **Hosted Backend Deployment**: No public HTTPS FastAPI URL is configured in `VITE_API_BASE_URL` yet, and `fastapi`/`uvicorn` are not installed in this build container, so browser E2E checks ran against mocked HTTP responses implementing Pavan's backend schema rather than a live running FastAPI process.

---

## 6. Build & Test Results

*(Updated after final edit — see verification run below)*
- **TypeScript Unit & Contract Tests (`./node_modules/.bin/tsx --test tests/socAnalytics.test.ts`)**: `13/13` passing.
- **TypeScript Typecheck (`npm run lint` / `tsc --noEmit`)**: `0` errors.
- **Production Build (`npm run build`)**: Succeeds cleanly (`dist/`).
- **Headless Chromium Verification (`http://localhost:3000`, `1440×900`)**: Verified against mocked FastAPI HTTP responses covering Error + Retry recovery, Success alert & activity rendering, Empty `[]` response handling, and responsive table layout without button clipping.
