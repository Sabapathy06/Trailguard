# TrailGuard Frontend — Day 6 QA, Debugging & Validation Report

**Project:** TrailGuard (`https://github.com/Sabapathy06/Trailguard`)  
**Team:** Cyberpunk · **Role:** Saba – Frontend Development  
**Sprint Phase:** Day 6 — Frontend Testing, Debugging & Quality Validation  
**Live Reference URL:** `https://trailguard-frontend.onrender.com/`  

---

## 1. Executive QA Summary & Scope

Day 6 focused on end-to-end stability, contract accuracy against the current Python/FastAPI backend (`/backend/app/main.py`, `/backend/app/models.py`, `/backend/app/analysis.py`), cross-viewport responsiveness, error/empty/loading state resilience, Day 3–5 regression protection, and visual fidelity against Day 1 Stitch-generated baselines.

- **Scope strictly honored:** Only `src/`, `tests/`, and `docs/` were modified. Zero changes were made to `/backend/*`, zero UI redesigns or unrequested features were added, Read-Only Backend Mode safeguards were preserved and extended, and no changes were pushed to GitHub.
- **Outcome:** All **21** unit and mocked FastAPI contract tests pass (`tests/socAnalytics.test.ts`), `npm run build` and `npm run lint` pass cleanly, and headless Chromium verification (`playwright-cli`) confirmed **0** horizontal overflows across all 5 target viewports and full functionality across all 10 routes in both Demo Fallback Mode and Mocked Live Backend Mode.

---

## 2. Environment & Test Methodology

| Dimension | Details |
| :--- | :--- |
| Frontend Stack | React 19, TypeScript, Vite 6, Tailwind CSS v4 |
| Automated Unit & Mocked Contract Runner | `npx --yes tsx --test tests/socAnalytics.test.ts` (21 tests using Node `node:test` + ephemeral `node:http` servers) |
| Headless Browser Verification | Chromium via `playwright-cli` against local Vite dev server (`http://localhost:3000`, `DISABLE_HMR=true`) |
| Mocked Backend API Testing (**Explicit Label**) | Container environment does not include Python `fastapi` (`ModuleNotFoundError`), and live Render was not mutated. All live backend integration and error tests were executed against ephemeral **Node `http.createServer` Mocked API servers** matching `/backend/app/main.py` schemas and headers (`Access-Control-Allow-Origin: *`, `X-Total-Count`). |
| Build & Static Checks | `compile_applet` (`npm run build`) and `lint_applet` (`npm run lint` / `tsc --noEmit`) |

---

## 3. Complete Frontend Page & Route Inventory

Every navigation route in `src/components/Sidebar.tsx` was rendered and exercised interactively in headless Chromium in both **Demo Fallback Mode** and **Mocked Live Backend Mode**:

1. **`dashboard` (`DashboardView`)** — Security overview KPIs, `1h`/`24h`/`7d` time filter, interactive SVG timeline chart points (`Day -5`..`Today`) + keyboard focus, severity donut breakdown, Incident overview panel, Recent security activity panel, 6-stage interactive monitoring pipeline strip.
2. **`threat-detection` (`AlertsView`)** — KPI cluster, state tabs (`All Events`, `Requires Review`, `Suppressed / Noise`, `Simulation Events`), text search + `Severity`/`Source`/`Host`/`Time` filters + reset, column sorting (`Severity`, `Event ID`, `Timestamp`, `Host`, `Score`), pagination, `Simulate Ingest` (with pending disable), `Export CSV` (`"Unscored"` when `hasAnomalyScore === false`), expandable Threat Detail Panel, Read-Only lock on quick actions in Live Mode.
3. **`incidents` (`IncidentsView`)** — Status tabs, search & tag filters, severity/assignee filters, dossier list + detail view, `Create Manual Incident` modal (Demo Mode) / `Create Incident (Read-Only)` locked button (Live Mode), `Raw JSON` inspection modal, incident timeline & notes display.
4. **`ai-investigation` (`AiInvestigationView`)** — Event dossier selector, Model Version & AI Confidence pills, Live/Rule-Based/Unavailable/Error provenance banner, separated Threat Severity vs Anomaly/Priority Score cards, `RULE-BASED INVESTIGATION` vs `AI-GENERATED EXPLANATION` card, Recommended Next Steps, Normalized Event Evidence table, Entity Correlation Context, MITRE ATT&CK Alignment, Read-Only Analyst Actions lock (Live Mode), Forensic Artifacts gallery & Lightbox modal (Demo Mode only).
5. **`simulation-lab` (`SimulationLabView`)** — 4 adversary emulation scenario cards, `Launch Vector` triggering local simulation (Demo Mode) or `POST /api/events/ingest` (Live Mode).
6. **`response-queue` (`ResponseQueueView`)** — Containment staging queue table; Demo dry-run approve/dismiss vs Read-Only locked controls in Live Mode.
7. **`log-management` (`LogManagementView`)** — Normalized telemetry JSON log stream, search filter, `Host unavailable` / `Source unavailable` attribution when omitted by `/api/alerts`, empty & error states.
8. **`performance` (`PerformanceView`)** — `/health` probe telemetry, SQLite connectivity badge, latency & last sync timestamp, Backend Endpoint & Capability Matrix (`6 / 7` connected when all current FastAPI endpoints succeed, `5 / 7` if `/incidents` fails), Monitoring Component States.
9. **`audit-trail` (`AuditTrailView`)** — Client-side session ledger honestly labeled (`Client Session Ledger (/api/audit not implemented in backend)` in Live Mode).
10. **`settings` (`SettingsView`)** — Theme switcher (Dark SOC / High-Contrast Light), FastAPI Backend Base URL input with strict `http://` / `https://` protocol validation, `Apply & Probe Backend`, `Test GET /health`, `Use Demo Mode`, Auto-Refresh toggle, SOAR gate toggle, threshold slider.

---

## 4. Interactive Controls, Search, Notifications & Navigation Verification

| Control / Flow | Tested Behavior | Verification Result |
| :--- | :--- | :--- |
| **Global Search (`TopHeader.tsx`)** | `Cmd+K` / input typing, `ArrowDown` + `Enter`, no-matches fallback, alert `event_id` mapping, synthetic placeholder exclusion | Navigated directly to `AI Investigation` for selected `EVT-*`; `Unattributed host` & `Unavailable` excluded from host results |
| **Notifications Popover** | Open bell popover, `Escape` key dismiss, outside-click dismiss, alert selection | Opened cleanly; closed reliably via `Escape` and outside click (`notifContainerRef` fix) |
| **Tenant Switcher (`Sidebar.tsx`)** | Switch `TG TECHgium SOC` -> `Prod Cloud VPC-01` | Updated active workspace display and fired audit/toast feedback |
| **Contrast Theme Toggle** | Dark SOC <-> High-Contrast Light | Toggled `.dark` class cleanly across views (`docs/screenshots/day6/dashboard-light.png`) |
| **Forensic Lightbox Modal** | Open artifact image in `AiInvestigationView` (Demo Mode) & close button | Modal rendered and closed cleanly |
| **Modals (`IncidentsView`)** | Open `Create Manual Incident` & `Cancel`; open `Raw JSON` & close | Rendered and dismissed without backdrop/focus issues |

---

## 5. Loading, Empty, Error & Retry State Matrix

| View / Component | Loading State | Empty (`[]`) State | HTTP / Network Error State (`400`/`401`/`403`/`404`/`500`/`503`) | Retry Recovery |
| :--- | :--- | :--- | :--- | :--- |
| **`DashboardView`** | Animated metric/chart/donut/activity skeleton cards (`aria-busy="true"`) | Clean empty chart/incidents/activity panels with `Expand to 7d` or `Refresh`; `Backend Synced` provenance (`incidentsOrigin`) | Top provenance warning banner + inline error panel in Recent Activity | `Check /health` / `Retry` restores live data |
| **`AlertsView`** | Skeleton table rows + `'—'` in all 4 KPI cards | `"No security alerts reported by the backend"` + `Refresh Alerts` / `Simulate Ingest` | Alert banner (`role="alert"`) + `'—'` in KPI cards (no misleading `0`s) | `Retry Alerts` restores populated rows |
| **`IncidentsView`** | Loading banner / disabled controls | Clean empty dossier panel | Alert banner with status message & `Retry` | `Retry` restores `/api/incidents` |
| **`AiInvestigationView`** | `aria-busy="true"` loading skeleton | `"No backend security alerts available"` + action buttons | Distinguishes `404 event_not_found` vs `404`/`501` unimplemented vs `503 ai_unavailable` vs `400`/`401`/`403`/`500` error | `Retry Analysis` / `Sync API` re-fetches `/analyze` |
| **`LogManagementView`** | Skeleton blocks | Clean empty message | Critical alert banner with `Retry` | `Retry` reloads records |
| **`PerformanceView`** | Disabled spinning `Checking /health...` button | Matrix displays `DISCONNECTED` / `UNAVAILABLE` states | Critical status banner + `Retry Health Probe` | `Retry Health Probe` updates matrix |

---

## 6. Backend Schema & Calculation Accuracy Audit

Verified directly against `/backend/app/main.py`, `/backend/app/models.py`, and `/backend/app/analysis.py`:

- **`POST /api/events/{event_id}/analyze` & `GET /api/events/{event_id}/analysis` (`EventAnalysis`)**:
  - Backend returns `{ event_id, input_event_reference, score, severity, model_version, explanation, recommendations, analyzed_at }` powered by `RuleBasedInvestigator` (`MODEL_VERSION = "severity-priority-v1"`, scores `{ low: 10, medium: 35, high: 65, critical: 90 }`).
  - Frontend `normalizeThreatAnalysisFromApi` now maps `score`, `input_event_reference` (checked before fallback `'Unavailable'`), `recommendations`, and `analyzed_at`, and detects `severity-priority-v1` to render **`RULE-BASED INVESTIGATION` / `Rule-Based · Not LLM`** rather than misleadingly claiming external LLM/ML output.
  - Missing events return HTTP `404` with `error.code = "event_not_found"`, which `buildUnavailableBackendDossier` now surfaces distinctly (`UNAVAILABLE · EVENT NOT IN SECURITY_EVENTS`) instead of assuming the endpoint is unimplemented.
- **`GET /api/alerts`**: Backend omits `host`, `source_tool`, `event_type`, `raw_reference`, and `anomaly_score`. Frontend continues rendering `Host unavailable`, `Source unavailable`, `Ref unavailable`, and `Unscored` (both in UI and CSV export) with zero fabrication.
- **`GET /api/metrics`**: Backend `/api/metrics` ignores `?range=`. In Live Mode, `App.tsx` now uses `backendMetrics` only when `dashboardTimeRange === '7d'` and recalculates `'1h'` / `'24h'` from `alerts` and `incidents` so KPI cards match the scoped charts and activity panels.
- **`GET /api/incidents`**: Read-only endpoint (`host`, `assignee`, `timeline`, `notes` omitted); UI stays locked in Read-Only Backend Mode.

---

## 7. Day 3, Day 4 & Day 5 Regression Verification

- **Day 3 Regressions:** Global search maps alert selection to `a.event_id`; `Refresh` updates alerts, incidents, metrics, and health cleanly; `Simulate Ingest` requires HTTP `201` on `POST /api/events/ingest` and re-fetches `/api/alerts` + `/api/metrics` without fabricating alerts when backend rules skip alert creation.
- **Day 4 Regressions:** CSV export outputs `"Unscored"` when `hasAnomalyScore === false`; `pruneStaleInvestigationCache` evicts cached unavailable/error analysis entries upon alert refresh while retaining completed dossiers.
- **Day 5 Regressions:** Missing incident `timeline`, `notes`, `host`, and `assignee` show explicit unavailable notices without fabrication; `buildSystemEndpointStatuses` reports real per-endpoint state (updated to `connected` for `POST /api/events/{event_id}/analyze`); Read-Only locks prevent client-side mutation desync when connected to FastAPI.

---

## 8. Visual & Baseline UI Comparison

Compared Day 1 baselines (`docs/screenshots/{dashboard,alerts,incidents,ai-investigation}.png`) side-by-side against Day 6 captures (`docs/screenshots/day6/*`):

- Preserved the exact dark SOC `#0b0f14`-family surface hierarchy, `#46efcf` teal primary accents, monospace uppercase telemetry eyebrows, 12-column analytics grid, 2-column Alert/Incident split, and 8/4 AI Investigation workspace.
- Verified high-contrast Light Mode (`docs/screenshots/day6/dashboard-light.png`) maintains legible text contrast across cards, charts, banners, and controls.

---

## 9. Responsive Viewport & Cross-Layout Matrix

Measured programmatically in headless Chromium (`document.documentElement.scrollWidth <= window.innerWidth`):

| Viewport | `dashboard` | `threat-detection` | `incidents` | `ai-investigation` | `performance` | `settings` | Overflow |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`1440×900` (Desktop)** | `1440 / 1440` | `1440 / 1440` | `1440 / 1440` | `1440 / 1440` | `1440 / 1440` | `1440 / 1440` | **None** |
| **`1366×768` (Laptop)** | `1366 / 1366` | `1366 / 1366` | `1366 / 1366` | `1366 / 1366` | `1366 / 1366` | `1366 / 1366` | **None** |
| **`768×1024` (Tablet)** | `768 / 768` | `768 / 768` | `768 / 768` | `768 / 768` | `768 / 768` | `768 / 768` | **None** |
| **`390×844` (Mobile)** | `390 / 390` | `390 / 390` | `390 / 390` | `390 / 390` | `390 / 390` | `390 / 390` | **None** |
| **`360×780` (Small Mobile)** | `360 / 360` | `360 / 360` | `360 / 360` | `360 / 360` | `360 / 360` | `360 / 360` | **None** |

Mobile navigation drawer open/close and narrow-screen header spacing verified cleanly at `390×844` and `360×780`.

---

## 10. Accessibility & Keyboard Interaction Checks

- Added `tabIndex={0}`, `aria-label`, `onFocus`, and `onClick` handlers to timeline SVG `<circle>` data points in `DashboardView.tsx` so keyboard and touch users can inspect individual buckets.
- Added `Escape` key and outside-click dismissal to the Notification popover in `TopHeader.tsx`.
- Verified `aria-busy="true"`, `aria-pressed`, `aria-expanded`, `aria-sort`, and `role="alert"` landmarks across views.

---

## 11. Frontend Security & Safe UI Validation Checks

- **XSS Rendering Safety:** Verified in browser via injected `<img src=x onerror="window.__xssTriggered=true">` inside backend alert `description` — React escaped and rendered the string literally (`window.__xssTriggered === undefined`).
- **URL Protocol Guard (`SettingsView`):** Verified `javascript:alert(1)` is blocked with a warning toast before saving or probing `apiBaseUrl`.
- **Credential Hygiene:** `sanitizeApiUrlForDisplay` strips embedded userinfo/query tokens; zero API keys or private secrets exist in `src/` or `.env.example`.
- **Read-Only Backend Guardrails:** `handleAlertQuickAction`, `handleAiAnalystAction`, `Create Incident`, incident status mutations, and Response Queue actions remain strictly disabled/blocked in Live Backend Mode when backend write/SOAR endpoints are absent.

---

## 12. Defects Discovered & Fixed

| ID | File(s) | Defect / Mismatch | Fix Applied | Status |
| :--- | :--- | :--- | :--- | :---: |
| **DEF-01** | `trailguardApi.ts`, `socAnalytics.ts`, `AiInvestigationView.tsx`, `OperationsViews.tsx` | Frontend treated `POST /api/events/{id}/analyze` as unimplemented and did not map Pavan's `EventAnalysis` fields (`score`, `input_event_reference`, `recommendations`, `analyzed_at`, `model_version: "severity-priority-v1"`), or mislabeled rule-based scoring as LLM AI. | Mapped full `EventAnalysis` schema; marked `/api/events/{event_id}/analyze` connected when DB is healthy; labeled `severity-priority-v1` honestly as `RULE-BASED INVESTIGATION` / `Rule-Based · Not LLM`. | Fixed |
| **DEF-02** | `trailguardApi.ts`, `AiInvestigationView.tsx` | HTTP `404` `event_not_found` was indistinguishable from an unimplemented `/analyze` endpoint (`ENDPOINT NOT IMPLEMENTED`). | Parsed `errorCode === 'event_not_found'` cleanly to report `UNAVAILABLE · EVENT NOT IN SECURITY_EVENTS`. | Fixed |
| **DEF-03** | `App.tsx` | Changing Dashboard time range (`1h`/`24h`) in Live Mode kept showing aggregate `7d` backend `/api/metrics` totals (backend ignores `?range=`), causing KPI/chart mismatch. | Applied `backendMetrics` only on `7d`; computed `1h`/`24h` via `computeDashboardMetrics` in sync with scoped alerts. | Fixed |
| **DEF-04** | `DashboardView.tsx` | Incident Overview footer checked `incidents[0]?.dataOrigin === 'backend'`, showing `"Demo Sample Dossiers"` if backend returned `[]`. | Added `incidentsOrigin` prop passed from `App.tsx`. | Fixed |
| **DEF-05** | `DashboardView.tsx` | `low` severity incidents in Incident Overview fell through to `severity-medium` orange styling; SVG timeline dots lacked keyboard focus/click support. | Added explicit `low` severity classes and `tabIndex={0}` / `onFocus` / `onClick` on chart points. | Fixed |
| **DEF-06** | `App.tsx` | `handleAlertQuickAction` and `handleAiAnalystAction` mutated client state even in Live Backend Mode despite lacking backend endpoints. | Added `systemStatus.connectionState === 'connected'` Read-Only guards. | Fixed |
| **DEF-07** | `TopHeader.tsx` | Global search host aggregation included synthetic `'Unattributed host'` / `'Unavailable'` placeholders; Notifications popover didn't close on outside click or `Escape`; mobile header spacing was tight at `360px`. | Excluded synthetic host placeholders, added `notifContainerRef` + `Escape`/outside-click listener, tightened mobile spacing. | Fixed |
| **DEF-08** | `AlertsView.tsx` | `Simulate Ingest` buttons could be double-clicked while pending; KPI cards showed `0` instead of `'—'` when `/api/alerts` returned an error. | Disabled `Simulate Ingest` while `simulating || isLoading` and rendered `'—'` in KPI cards during load/error. | Fixed |
| **DEF-09** | `OperationsViews.tsx` | `SettingsView` accepted arbitrary URL schemes (`javascript:`, malformed strings) in `Apply & Probe Backend`. | Enforced `http:` / `https:` `URL` validation prior to saving and probing. | Fixed |

---

## 13. Unit & Mocked Contract Test Results

- Command: `npx --yes tsx --test tests/socAnalytics.test.ts`
- Result: **21 passed / 0 failed** (duration ~0.73s).
- Coverage includes: Day 1–2 analytics (`filterAlertsByTimeRange`, `computeDashboardMetrics`, sorting/filtering, timestamp parsing), Day 3 Pavan contract normalizers & `ingestLiveEventAndRefresh`, Day 4 `normalizeThreatAnalysisFromApi` / CSV `"Unscored"` / cache pruning, Day 5 incident timeline & notes / endpoint matrix (updated to expect `/analyze` `'connected'` & `5` connected endpoints when `/incidents` fails), and Day 6 `RuleBasedInvestigator` mapping + `404 event_not_found` vs `400`/`401`/`403`/`500`/`503` + Global Search host placeholder exclusion.

---

## 14. Build, TypeScript & Lint Verification

- **`npm run build` (`compile_applet`):** Succeeded with zero bundling errors.
- **`npm run lint` (`lint_applet`):** Succeeded with zero TypeScript / lint errors.

---

## 15. Curated Screenshot Evidence Index

Saved under `docs/screenshots/day6/`:
- `dashboard-desktop.png` (Demo Mode, `1440×900`)
- `alerts-desktop.png` (Demo Mode, `1440×900`)
- `incidents-desktop.png` (Demo Mode, `1440×900`)
- `ai-investigation-desktop.png` (Demo Mode, `1440×900`)
- `operations-desktop.png` (Performance / System Health, `1440×900`)
- `dashboard-light.png` (High-Contrast Light Mode, `1440×900`)
- `dashboard-tablet-768.png` (`768×1024`)
- `dashboard-mobile-390.png` (`390×844`)
- `alerts-mobile-390.png` (`390×844`)
- `live-mock-dashboard.png` (Mocked FastAPI Live Mode, `1440×900`)
- `live-mock-alerts.png` (Mocked FastAPI Live Mode + XSS text rendering + HTTP 201 Ingest, `1440×900`)
- `live-mock-ai-investigation.png` (Mocked FastAPI `RuleBasedInvestigator`, `1440×900`)
- `live-mock-performance.png` (Mocked FastAPI `6 / 7` endpoints connected, `1440×900`)

---

## 16. Remaining Backend / External ML / SOAR Blockers

1. `/api/alerts` omits `host`, `source_tool`, `event_type`, and `raw_reference`.
2. `/api/incidents` omits `host`, `assignee`, `timeline`, and `notes`.
3. `/api/metrics` ignores `?range=1h` and `?range=24h` query filtering.
4. `POST /api/events/{event_id}/analyze` uses rule-based `severity-priority-v1` (external LLM/ML anomaly inference not yet integrated).
5. Mutating endpoints (`PATCH /api/alerts/{id}`, `POST/PATCH /api/incidents`, `POST /api/soar/*`, `GET /api/audit`) and user authentication are not yet implemented in `/backend/app/main.py`.

---

## 17. Known Non-Blocking Observations

- At `768×1024` tablet width, the global search input placeholder visually truncates to `"Se"` beside the `⌘K` badge inside the single-row top bar; layout has zero horizontal overflow and remains functional on focus.
- Container environment defaults `VITE_API_BASE_URL` or browser probe target (`http://localhost:8000` when unreachable) to trigger a clean Demo Fallback with inline notice banner and `Check /health` / `Retry` buttons.

---

## 18. Console & Network Error Review

- Zero uncaught React runtime exceptions or `pageerror` events occurred across all tested routes.
- Expected browser console network errors appeared only when: (a) probing unreachable default `http://localhost:8000` in Demo Fallback Mode, and (b) intentionally triggering `400`, `401`, `403`, `404`, `500`, and `503` responses against the mocked FastAPI server to validate UI error recovery.

---

## 19. QA Gate Summary Table

| Test | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :---: |
| All 10 Routes Navigation (Demo Mode) | All 10 views render without runtime errors | Rendered cleanly across all 10 routes | PASS |
| All Core Views (Mocked Live Backend Mode) | Real fields mapped; omitted fields labeled Unavailable | Mapped `/health`, `/alerts`, `/incidents`, `/metrics`, `/ingest`, `/analyze` accurately | PASS |
| RuleBasedInvestigator Contract Mapping | Score, ref, recommendations, `Rule-Based · Not LLM` badge shown | Verified `90 / 100`, `syslog:auth_fail_9941`, `severity-priority-v1`, non-LLM label | PASS |
| Loading, Empty (`[]`) & Retry States | Skeleton loaders, honest empty state, working Retry | All loading/empty/retry states verified across views | PASS |
| HTTP Error States (`400`/`401`/`403`/`404`/`500`/`503`) | Distinct error/unavailable copy, `'—'` KPIs, no fabrication | `404 event_not_found`, `503`, and 4xx/5xx handled without crash or fake scores | PASS |
| Read-Only Backend Safeguards | Mutating alert/incident/SOAR/AI actions blocked in Live Mode | Locked tooltips/notices and zero false state mutations confirmed | PASS |
| Global Search & Notification Popover | Correct `event_id` routing, no placeholder hosts, Esc/outside close | Verified `EVT-92809-TG` navigation, placeholder exclusion, Esc/outside dismiss | PASS |
| Responsive Viewports (`1440`..`360`) | `scrollWidth <= innerWidth` across views & mobile drawer | `overflow: false` on every viewport & view matrix cell | PASS |
| XSS & URL Security Checks | Script payload escaped; `javascript:` URL rejected | `window.__xssTriggered === undefined`; invalid URL toast blocked probe | PASS |
| Automated Unit & Mocked API Suite | 100% pass on `tests/socAnalytics.test.ts` | **21 / 21 passed** (`npx --yes tsx --test tests/socAnalytics.test.ts`) | PASS |
| Production Build & TypeScript Lint | Clean `vite build` and `tsc --noEmit` | Both `compile_applet` and `lint_applet` passed | PASS |

---

## 20. Sign-off & Readiness for Day 7

The TrailGuard frontend is **verified and stabilized for Day 6 QA completion** and ready for **Day 7 Deployment & Final Production Integration** once Pavan's hosted HTTPS FastAPI `VITE_API_BASE_URL` and CORS origin configuration are finalized.
