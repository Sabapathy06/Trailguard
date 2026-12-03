# Day 4 Frontend Audit Report — TrailGuard

- **Role**: Saba – Frontend Developer
- **Sprint**: Day 4 – Machine Learning & AI Investigation
- **Repository**: `Sabapathy06/Trailguard` (`main`)
- **Audit Scope**: Read-only verification of current frontend source code, API service layer, TypeScript interfaces, existing documentation, backend API surface (`/backend/app/*`), TypeScript checks, production Vite build, and test suite.

---

## 1. Executive Summary

- **Frontend Code & Client Architecture Readiness (Saba)**: **~98%** complete.
  - All core Day 4 UI views (`AlertsView` Threat Detail Panel and `AiInvestigationView`), TypeScript interfaces (`src/types/soc.ts`), API normalizers (`src/services/trailguardApi.ts`), non-fabrication safeguards, read-only action gating, loading/empty/unavailable/error-retry states, CSV `Unscored` export handling, investigation cache invalidation on backend alert reloads, and responsive Tailwind layouts are implemented and passing static checks, production build, and unit/contract tests (`16/16`).
  - Only live `VITE_API_BASE_URL` configuration and final live E2E verification against Pavan's and Kevin's deployed Day 4 backend/ML endpoints remain on Saba's side.
- **Overall End-to-End Day 4 Readiness (Frontend + Backend + ML/AI)**: **~60%**.
  - Inspecting `/backend/app/main.py` confirms that the live FastAPI backend currently exposes only `GET /health`, `GET /api/alerts`, `GET /api/incidents`, `GET /api/metrics`, `POST /api/events/ingest`, and `POST /api/events/ingest/wazuh`.
  - It does **not** yet implement `POST /api/events/{event_id}/analyze`, ML anomaly scoring (`anomaly_score`, `model_version`), AI investigation explanations (`ai_explanation`, `recommended_next_steps`), or a `security_events` SQL JOIN inside `GET /api/alerts`. Consequently, Day 4 ML/AI paths have only been verified against unit tests and mocked HTTP responses, not against live FastAPI + ML/AI execution.

---

## 2. Day 4 Verification Matrix

| Feature / Requirement | Status | Findings & Code Evidence |
| :--- | :--- | :--- |
| Threat detail panel | **Complete** | Selecting an alert row, chevron toggle, or Quick Triage icon in `src/views/AlertsView.tsx` (lines `878–897`, `1009–1314`) expands the inline Threat Detail Panel. Selecting `Investigate`, `Open Full Investigation`, or `Inspect Threat Dossier` (lines `1000`, `1050`, `1248`) navigates to `AiInvestigationView` using `row.event_id`. Demo default `expandedId` (`'EVT-92810-TG'`, line `61`) is isolated to Demo Mode. |
| Alert data mapping | **Partial** | Frontend mapping in `src/services/trailguardApi.ts` (`normalizeAlertFromApi` lines `306–461`; `normalizeThreatAnalysisFromApi` lines `910–1135`) and `src/components/TopHeader.tsx` (`event_id` mapping lines `58–65`, `536`) accurately maps `event_id`, `alert_id`, `timestamp`/`created_at`, `host`, `source_tool`, `event_type`/`title`, `severity`, `description`, `raw_reference`, and Day 4 ML/AI fields without fabricating missing data. **Gap (Backend)**: `GET /api/alerts` in `backend/app/main.py` (lines `82–101`) queries only the `alerts` table without joining `security_events`, so live backend responses omit `host`, `source_tool`, `event_type`, and `raw_reference` (rendered safely as `Unattributed host` / `Unavailable`). |
| Evidence display | **Partial** | `AlertsView.tsx` (lines `1091–1120`) renders `raw_reference` and `rawPayload`; `AiInvestigationView.tsx` (lines `594–600`, `830–909`) renders `Evidence / Raw Reference` and the `Normalized Event Evidence` table (`telemetryRows` / `evidence`). **Gap (Backend)**: Live `/api/alerts` lacks `raw_reference`, and `POST /api/events/{event_id}/analyze` (for multi-row correlated `evidence`) is not yet implemented in `backend/app/main.py`. |
| Severity display | **Complete** | `severity` (`critical \| high \| medium \| low`) is strictly separated from anomaly scores in `src/types/soc.ts`, `AlertsView.tsx` (lines `898–906`, `1130–1139`), and `AiInvestigationView.tsx` (lines `546–558`, `667–670`). |
| ML anomaly score | **Partial** | Frontend parses `anomaly_score` (`0–100` or `0–1` float) via `parseMlAnomalyScore()` (`trailguardApi.ts` lines `266–275`), labels it `"ML-Derived Anomaly Score (Not a Confirmed Attack)"`, and renders `Unavailable (Not scored)` / `"No backend ML score computed — frontend will not fabricate a score"` when absent (`AlertsView.tsx` lines `988–990`, `1141–1155`; `AiInvestigationView.tsx` lines `614–648`). CSV export (`AlertsView.tsx` `handleExportCsv` via `buildAlertsCsvContent` in `src/utils/socAnalytics.ts`) now exports `"Unscored"` when `hasAnomalyScore === false` while preserving real scores. **Gap (ML/Backend)**: Backend currently returns no real ML `anomaly_score`. |
| Model version | **Partial** | Mapped from `model_version` / `modelVersion` / `model_name` in `trailguardApi.ts` (lines `378–381`, `969–975`) and displayed separately in `AlertsView.tsx` (lines `1157–1164`) and `AiInvestigationView.tsx` (lines `378–383`, `655–658`) with `Unavailable` fallback when omitted. **Gap (ML/Backend)**: No live backend ML model populates `model_version`. |
| AI investigation explanation | **Partial** | `AiInvestigationView.tsx` (lines `677–828`) and `AlertsView.tsx` (lines `1180–1217`) display `AI-GENERATED EXPLANATION`, `NON-DETERMINISTIC` and `AI-Generated · Verify Evidence` badges, narrative paragraphs (`ai_explanation`), and optional `recommended_next_steps` (`recommended_actions` / `recommended_steps`). Demo samples are stamped `Demo Sample · Not Live` and excluded from connected backend mode (`trailguardApi.ts` lines `1279–1296`). `AiInvestigationView.tsx` (`pruneStaleInvestigationCache` in `src/utils/socAnalytics.ts`) now evicts stale `'unavailable'`, `'pending'`, and `'error'` live entries (and `analysisErrors`) when `Sync API` or polling successfully reloads backend alerts while keeping `'completed'` dossiers cached and preserving `Retry Analysis` / `Re-correlate`. **Gap (ML/Backend)**: `POST /api/events/{event_id}/analyze` is missing from `backend/app/main.py`. |
| Loading state | **Complete** | Skeleton UI with `aria-busy="true"` renders in `AiInvestigationView.tsx` (lines `150–180`), `AlertsView.tsx` (lines `748–759`), and `DashboardView.tsx` (lines `353–369`), alongside in-flight `REQUESTING ANALYSIS...` and `Retrying...` button states. |
| Empty state | **Complete** | Zero-alert and no-filter-match empty states exist in `AlertsView.tsx` (lines `788–845`), `AiInvestigationView.tsx` (lines `183–238`), and `IncidentsView.tsx`, with `Refresh Backend Telemetry` and `Open Security Alerts` actions. |
| Error and retry | **Complete** | `analyzeEvent()` and `buildUnavailableBackendDossier()` (`trailguardApi.ts` lines `1137–1296`) distinguish HTTP `404`/`501`/`503` (`missing_ai_credentials`) as `'unavailable'` from `500`/network errors as `'error'`. `AiInvestigationView.tsx` (lines `428–515`, `730–755`) and `AlertsView.tsx` (lines `302–374`, `760–787`) render `role="alert"` diagnostics plus functional `Retry Analysis`, `Retry Alerts`, and `Sync API` buttons. |
| Responsive UI | **Complete** | Responsive 12-column Tailwind grids (`grid-cols-1 lg:grid-cols-12`, `sm:grid-cols-2`, `md:grid-cols-2`), horizontal table scroll wrappers (`overflow-x-auto`), `break-all`/`break-words` wrapping on IDs/references/errors, and mobile navigation drawer (`Sidebar.tsx`) are implemented. Re-verification on mobile/desktop with real Day 4 backend payloads remains once deployed. |
| Existing functionality | **Complete** | Existing trail/SOC theme, Stitch layout, `DashboardView`, `IncidentsView`, `TopHeader` search (`event_id` mapping), time-range filters (`1h`/`24h`/`7d`), sorting, pagination, CSV export, and `Read-Only Backend Mode` action gating (`AlertsView.tsx` lines `1226–1237`; `AiInvestigationView.tsx` lines `1087–1096`) remain intact. |

---

## 3. Completed vs. Partially Completed vs. Pending Tasks

### Completed (Frontend — Saba)
- Extended `Alert` and `ThreatAnalysis` / `InvestigationDossier` TypeScript models in `src/types/soc.ts` for Day 4 fields (`modelVersion`, `investigationStatus`, `aiExplanation`, `recommendedSteps`, `anomalyScore: number | null`, `hasAnomalyScore`, `analysisState`, `statusCode`, `errorCode`, `errorMessage`).
- Built expanded inline `Threat Detail Panel` in `src/views/AlertsView.tsx` separating Event ID, Alert ID, Timestamp, Host, Source Tool, Evidence Ref, Event Type & Description, Raw Payload, Threat Severity, ML Anomaly Score, Model Version, Investigation Status, AI Explanation, Recommended Next Steps, and Read-Only Backend Mode gating.
- Fixed `handleExportCsv` in `src/views/AlertsView.tsx` via `buildAlertsCsvContent()` (`src/utils/socAnalytics.ts`) so unscored alerts (`hasAnomalyScore === false`) export `"Unscored"` instead of `0` while preserving real scores and exact CSV columns.
- Upgraded `src/views/AiInvestigationView.tsx` with `event_id` selector scoping, strictly separated Severity vs. ML-Derived Anomaly Score vs. Model Version vs. Investigation Status cards, non-deterministic AI explanation card, optional recommended next steps, raw evidence table, and full Loading / Empty / Unavailable / Error+Retry states.
- Fixed investigation cache refresh in `src/views/AiInvestigationView.tsx` via `pruneStaleInvestigationCache()` (`src/utils/socAnalytics.ts`) so reloading backend alerts via `Sync API` or polling evicts stale `'unavailable'`/`'pending'`/`'error'` live dossiers (and `analysisErrors`) for affected event IDs without re-fetching already-`'completed'` dossiers or breaking `Retry Analysis` / `Re-correlate`.
- Implemented `analyzeEvent()`, `normalizeThreatAnalysisFromApi()`, and `buildUnavailableBackendDossier()` in `src/services/trailguardApi.ts` with strict anti-fabrication guarantees when connected to the backend.
- Fixed `TopHeader.tsx` and `App.tsx` selection synchronization so alerts open via `event_id`.
- Added unit and mocked HTTP contract tests in `tests/socAnalytics.test.ts` covering Day 4 normalizers, omitted scores, `503 missing_ai_credentials`, `404`, `500` error states, CSV `"Unscored"` export, and investigation cache eviction.

### Partially Completed
- **Live ML/AI & Evidence Data Binding**: Frontend consumers and TypeScript schemas are built and tested against mocked HTTP contracts and headless Chromium routes, but real backend responses (`POST /api/events/{event_id}/analyze`, joined `/api/alerts` fields, live ML `anomaly_score` & `model_version`, live `ai_explanation`) do not exist yet in `backend/app/main.py`.

### Remaining Frontend Tasks (Saba)
1. Configure `VITE_API_BASE_URL` in Render/environment config once Pavan's updated HTTPS FastAPI backend is deployed, and run live E2E browser verification against real Day 4 ML/AI responses (replacing mocked route tests).

### Pending Backend Tasks (Pavan)
1. Implement `POST /api/events/{event_id}/analyze` in `backend/app/main.py` (orchestrating ML anomaly scoring + AI investigation explanation lookup/generation and returning the structured Day 4 contract).
2. Update `GET /api/alerts` SQL query and `Alert` Pydantic model (`backend/app/main.py`, `backend/app/models.py`) to `JOIN security_events` so `host`, `source_tool`, `event_type`, and `raw_reference` are returned, along with any stored ML/AI summary fields (`anomaly_score`, `model_version`, `investigation_status`, `ai_explanation`, `recommended_actions`).
3. Return structured HTTP `503` (`error.code: "missing_ai_credentials"`) when AI provider credentials are absent on the server, HTTP `404` when `event_id` does not exist, and HTTP `500` structured errors on unexpected failures.
4. Keep server-side AI credentials strictly in backend environment variables (never browser-side) and extend CORS `allow_methods` / `allow_headers` ahead of Day 5 alert status updates and analyst auth (`PATCH`, `Authorization`).

### Pending Cybersecurity / ML Tasks (Kevin)
1. Provide the anomaly detection model/scoring pipeline that outputs real statistical `anomaly_score` (`0–100` or `0–1`) and `model_version` for ingested `SecurityEvent` records (returning `null`/unscored rather than placeholder numbers when unavailable).
2. Define and calibrate the AI investigation explanation generator and prompt/guardrails producing `ai_explanation` (non-deterministic investigative hypothesis anchored to real telemetry/evidence, explicitly avoiding claiming confirmed attacks from raw anomaly scores) and optional `recommended_next_steps`.
3. Validate security-domain accuracy of MITRE / correlation fields and investigation status taxonomy (`UNCONFIRMED`, `TRIAGED`, `ESCALATED`, `FALSE_POSITIVE`, `UNAVAILABLE`).

---

## 4. Build & Test Verification Results (Actual Executed)

1. **TypeScript Type Check (`npm run lint` -> `tsc --noEmit`)**:
   - Result: **Passed** (`exit code 0`, `0` errors).
2. **Production Build (`npm run build` -> `vite build`)**:
   - Result: **Passed** (`vite v8.4.0`; non-blocking Vite warnings for `__dirname` in `vite.config.ts:22:40` and chunk size > 500 kB).
3. **Unit & Mock FastAPI Contract Tests (`npx --yes tsx --test tests/socAnalytics.test.ts`)**:
   - Result: **Passed (`16/16` subtests, `0` failed)**, including Subtests 15 and 16 verifying CSV `"Unscored"` export formatting (`hasAnomalyScore === false` vs numeric `91` / `0`) and `pruneStaleInvestigationCache` eviction on backend alert reload while preserving completed dossiers.
4. **Headless Chromium Browser Verification (`playwright-cli` against `http://localhost:3000` with mocked FastAPI routes)**:
   - Verified downloaded CSV (`trailguard-alerts-2026-12-03.csv`) exports `Unscored` for an unscored backend alert and `88` for a scored alert with all 9 columns intact.
   - Verified `AiInvestigationView` transitioned from `503` unavailable (`EVT-UNSCORED-LIVE`) through `Sync API` alert reload to freshly fetched `200 OK` (`91 / 100`, `iforest-v2.1`, `"Freshly recovered AI investigation after Sync API."`), preserved cached completed dossier for `EVT-SCORED-LIVE`, and kept `Re-correlate` functional.
5. **Live Backend Day 4 Verification**:
   - **Not Executed / Blocked**: Live end-to-end Day 4 ML/AI verification against real FastAPI + ML + AI endpoints cannot run until `/api/events/{event_id}/analyze` is implemented in `backend/app/main.py` and hosted for `VITE_API_BASE_URL`.
