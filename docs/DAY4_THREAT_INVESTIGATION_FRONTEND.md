# Day 4: Threat Detail & ML/AI Investigation Integration

- **Owner**: Saba (Frontend Development)
- **Repository**: `Sabapathy06/Trailguard` (`main`)
- **Date**: Day 4 Sprint Deliverable

---

## 1. Summary of Implemented Changes

The existing TrailGuard React + Tailwind CSS SOC interface, navigation, color system, and working features were preserved while upgrading both the **Threat Detail Panel** (`AlertsView`) and the **AI Investigation View** (`AiInvestigationView`) for real ML/AI backend integration without fabricating telemetry, anomaly scores, or AI narratives.

### Modified Files
1. `/src/types/soc.ts`
   - Extended `Alert` with optional ML/AI fields: `modelVersion`, `investigationStatus`, `aiExplanation`, and `recommendedSteps`.
   - Extended `ThreatAnalysis` (`InvestigationDossier`) with `alertId`, `timestamp`, `sourceTool`, `eventType`, `description`, `rawReference`, nullable `anomalyScore`, `hasAnomalyScore`, `mlScoreLabel`, `modelVersion`, `investigationStatus`, `analysisState` (`'completed' | 'pending' | 'unavailable' | 'error'`), `recommendedSteps`, nullable `blastRadiusNodes`, `statusCode`, `errorCode`, and `errorMessage`.
2. `/src/services/trailguardApi.ts`
   - Updated `normalizeAlertFromApi()` to ingest optional backend ML/AI fields (`anomaly_score`, `model_version`, `investigation_status`, `ai_explanation`, `recommended_actions`/`recommended_steps`) without calculating or inventing anomaly scores client-side.
   - Added `normalizeThreatAnalysisFromApi()` and `buildUnavailableBackendDossier()` inside `analyzeEvent(eventId, fallbackAlert, { backendConnected })`.
   - When connected to the live backend (or when an HTTP status code is returned), `analyzeEvent()` **never** falls back to sample `INVESTIGATION_CASES` or fabricated scores/narratives; HTTP `404`/`501`/`503` (including `missing_ai_credentials`) map cleanly to `'unavailable'`, and `500`/network failures map to `'error'` for Retry UI.
   - Labelled Demo Mode (`VITE_API_BASE_URL` unset / backend disconnected) remains isolated and clearly stamped as demonstration telemetry.
3. `/src/views/AlertsView.tsx`
   - Upgraded the expanded row **Threat Detail Panel** to present every event and investigation attribute separately: `Event ID`, `Alert ID`, `Timestamp`, `Host`, `Source Tool`, `Evidence / Raw Reference`, `Event Type & Description`, `Threat Severity`, `ML Anomaly Score` (`Unavailable (Not scored)` when omitted by backend), `Model Version`, `Investigation Status`, `AI-Generated Explanation`, and `Recommended Next Steps`.
   - Enforced action gating: in live backend mode, containment and status-mutation buttons are disabled under a clear `Read-Only Backend Mode` notice until backend persistence and analyst authorization exist; local dry-run triage remains available only in Demo Mode.
4. `/src/views/AiInvestigationView.tsx`
   - Fixed the dossier selector to use `event_id` (excluding sample case IDs when connected to a live backend).
   - Strictly separated **Threat Severity**, **ML-Derived Anomaly Score** (explicitly labelled `"Not a confirmed attack"`, shown as `Unavailable` with no `0/100` bar when absent), **Model Version**, **Investigation Status**, **Event Telemetry**, **AI-Generated Explanation** (`AI-GENERATED · VERIFY EVIDENCE`), and **Recommended Next Steps**.
   - Added explicit **Loading**, **Empty**, **Unavailable / Missing Credentials**, **Error + Retry**, and **Success** states.
   - Removed static `FORENSIC_ARTIFACTS` and fake Blast Radius IPs from live backend investigations, and gated mutating `Analyst Actions` in live backend mode.
5. `/src/components/TopHeader.tsx`
   - Fixed the notification popover alert click handler to pass `item.event_id` instead of `item.id` (`alert_id`) to `onInspectAlert`.
6. `/src/App.tsx`
   - Synchronized `selectedInvestigationId` with live backend alert `event_id` values after `/api/alerts` loads, passed `backendConnected` to `analyzeEvent()`, and passed `isLoading` + `onNavigateAlerts` to `AiInvestigationView`.
7. `/tests/socAnalytics.test.ts`
   - Added unit and local HTTP contract tests verifying enriched `/api/alerts` ML/AI normalization, omitted `anomaly_score` handling, `200 OK`, `503 missing_ai_credentials`, `404` unimplemented endpoint, and `500` error recovery.

---

## 2. Backend Contract & Field Mapping

### `POST /api/events/{event_id}/analyze`
Accepted backend response properties (`snake_case` and `camelCase` supported):
- Event context: `event_id`, `alert_id`, `timestamp` / `created_at`, `host`, `source_tool`, `event_type` / `title`, `description`, `raw_reference`
- Classification & ML/AI assessment:
  - `severity` (`critical | high | medium | low`) — strictly separate from ML score
  - `anomaly_score` (`number | null`, supports `0–100` or `0–1` float) — omitted/null renders `Unavailable`
  - `model_version` (`string | null`)
  - `investigation_status` / `status` (`string | null`)
  - `analysis_state` (`completed | pending | unavailable | error`, optional)
  - `ai_explanation` / `explanation` / `summary` (`string | string[] | null`)
  - `recommended_next_steps` / `recommended_steps` / `recommended_actions` (`string[] | null`)
  - `evidence` (optional correlated telemetry array)

---

## 3. Missing Backend Dependencies (Blocked on Backend Sprint Work)

As of inspection of `/backend/app/main.py`, the backend currently provides `GET /health`, `GET /api/alerts`, `GET /api/incidents`, `GET /api/metrics`, `POST /api/events/ingest`, and `POST /api/events/ingest/wazuh`. The following Day 4 capabilities are not yet present in the backend and are required for end-to-end live ML/AI execution:

1. **ML Anomaly Scoring Pipeline**: Compute and persist real ML-derived `anomaly_score` and `model_version` on events/alerts (must return `null` or omit when unscored).
2. **AI Investigation Endpoint (`POST /api/events/{event_id}/analyze`)**: Execute server-side AI investigation using server-configured AI provider credentials (never browser-side keys) and return `investigation_status`, `ai_explanation`, and optional `recommended_next_steps`.
3. **Structured Unavailable Responses**: Return HTTP `503` with `error.code: "missing_ai_credentials"` when AI provider keys are unconfigured on the backend so the frontend renders the unavailable state cleanly.
4. **Alert Triage Persistence & Authorization**: Authenticated `PATCH /api/alerts/{alert_id}` and SOAR execution endpoints before analyst triage/containment buttons can be enabled in live backend mode.

---

## 4. Verification Status

- **TypeScript (`npm run lint` / `tsc --noEmit`)**: Verified passing (`0` errors).
- **Production Build (`npm run build` / `vite build`)**: Verified passing.
- **Unit & Mock FastAPI Contract Tests (`tsx --test tests/socAnalytics.test.ts`)**: `14/14` passing.
- **Headless Chromium E2E Verification (`playwright-cli` on `http://localhost:3000`)**:
  - Verified Demo Mode (`Threat Detail Panel` + `AiInvestigationView` labelled `Demo Sample · Not Live`), Live Backend `Threat Detail Panel` (`Read-Only Backend Mode`), `503 missing_ai_credentials` unavailable state, `500` error + Retry recovery, `200 OK` full ML/AI payload display (`91 / 100`, `iforest-v2.1`, AI explanation, recommended next steps), Empty state (`0` backend alerts), and Mobile (`390×844`) responsive layout with `0` horizontal page overflow.
  - Note: Live backend ML/AI responses were verified against mocked FastAPI HTTP contract responses because `POST /api/events/{event_id}/analyze` is not yet implemented in `/backend/app/main.py`.
