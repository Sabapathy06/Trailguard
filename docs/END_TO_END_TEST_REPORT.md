# TrailGuard — End-to-End Test & Verification Report

**Test Date:** 2026-12-11  
**Environment:** Local Node.js 22 + Vite (`http://localhost:3000`) & Python 3.11 + Uvicorn FastAPI (`http://127.0.0.1:8001`) + Playwright Headless Chromium

---

## 1. Automated Unit, Contract & Security Suites

| Suite | Command | Outcome | Coverage |
| :--- | :--- | :--- | :--- |
| **Backend API, ML & Security** | `.venv/bin/python -m unittest discover -s backend/tests -v` | **19 / 19 PASS** | Health, pagination, UTC normalization, Wazuh/Suricata/Sysmon ingest, duplicate `409` & validation `422`, rule matching & benign guard, 60-min correlation, `IsolationForest` train & holdout benchmark, mocked Gemini HTTPS + local fallback, `?range=1h\|24h\|7d` metrics, RBAC/scrypt/HMAC auth, rate limiting, `WAZUH_INGEST_TOKEN`, SOAR dry-run queue, hash-chained `/api/audit`. |
| **Frontend Analytics & Contract** | `npm test` (`tsx --test tests/socAnalytics.test.ts`) | **23 / 23 PASS** | Time-window filtering, KPI calculation, alert sorting/filtering, FastAPI payload normalizers, CSV `"Unscored"` export, stale cache pruning, HTTP `400/401/403/404/500/503` recovery, RBAC session bootstrap/login/token injection, hybrid IsolationForest + MITRE alignment normalization. |
| **TypeScript Static Check** | `npm run lint` (`tsc --noEmit`) | **PASS (0 errors)** | Full strict compilation across React views, services, and utilities. |
| **Production Bundle** | `npm run build` (`vite build`) | **PASS** | Clean production build under `dist/` (`vite` + Tailwind CSS). |
| **Dependency Audit** | `npm audit --omit=dev --audit-level=high` | **PASS (0 vulnerabilities)** | Verified zero high/critical production JS dependency vulnerabilities. |

---

## 2. Live Full-Stack Browser Verification (Playwright E2E — Round 1 & Round 2)

Executed end-to-end against a clean temporary SQLite database and live `uvicorn backend.app.main:app` server (`127.0.0.1:8001`) connected dynamically from `http://localhost:3000`:

| Step | Flow Verified | Observed Result |
| :---: | :--- | :--- |
| **1** | **Settings -> Live Backend Connect** | Set `http://127.0.0.1:8001` via **Apply & Probe Backend** -> `Current state: CONNECTED`, `Live Backend` indicator green. |
| **2** | **RBAC Bootstrap & Sidebar Identity** | Clicked **Setup Admin Account** -> bootstrapped initial `admin` via `POST /api/auth/bootstrap` -> Header showed `admin (admin)` and Sidebar showed `SOC Lead Admin / ADMIN · Backend Live`. |
| **3** | **ML Model Training** | Clicked **Train IsolationForest Model** -> `POST /api/ml/train` trained `iforest-soc-v1` on 40 samples (`HTTP 200`). |
| **4** | **Simulation Lab Ingest** | Launched simulated exploit vector -> `POST /api/events/ingest` returned `HTTP 201` (`EVT-92811-TG`). |
| **5** | **Threat Detection & SOAR Staging** | Expanded `EVT-92811-TG` Threat Detail Panel -> inspected separated telemetry/ML (`63 / 100`)/AI status -> staged host isolation dry-run (`Stage Isolation: auth-srv-us-east.corp DRY-RUN`, single-line badge height `15px`). |
| **6** | **AI Threat Investigation** | Clicked **Inspect Threat Dossier** -> verified `MODEL: iforest-soc-v1`, `SYNTHESIS: LOCAL HYBRID`, `EVENT ANALYSIS: HYBRID ML & RULES`, `STATUS: COMPLETED`, MITRE ATT&CK `T1548`, and clicked **Confirm Threat & Triage** (`Alert marked triaged in FastAPI`). |
| **7** | **Incidents & Timeline / Notes Persistence** | Verified auto-correlated incident (`INC-113F8597`) + manually created `Playwright E2E Lateral SSH Escalation` (`POST /api/incidents`) + posted analyst note (`POST /api/incidents/{id}/notes`) rendered cleanly in both Timeline and Investigation Notes. |
| **8** | **Response Queue Dry-Run Approval** | Approved staged isolation (`POST /api/soar/{id}/approve`) -> status transitioned to `APPROVED DRY-RUN` with `admin` attribution. |
| **9** | **Hash-Chained Audit Trail** | Verified all 10 sequential operations recorded in `LIVE PERSISTENT /API/AUDIT LEDGER` with chained SHA-256 signatures. |
| **10** | **Dashboard, Theme & Mobile (`390x844`)** | Switched `1h` / `24h` / `7d`, verified dark <-> high-contrast light toggle, `desktopOverflow: false` (`1440x900`), `mobileOverflow: false` (`390x844`), `pageErrors: []`, and `consoleErrorsPostConnect: []`. |

### Round 1 -> Round 2 Defects Found & Fixed
1. **Alerts Stage Isolation Button Wrapping:** Added `min-w-0 flex-1 truncate` and `shrink-0 whitespace-nowrap` in `src/views/AlertsView.tsx` so long hostnames truncate cleanly and `DRY-RUN` stays single-line (`15px`).
2. **Stale `DETECTED_PENDING_AI` Status & Rule Copy in Investigation View:** Fixed `normalizeThreatAnalysisFromApi` in `src/services/trailguardApi.ts` and header/banner copy in `src/views/AiInvestigationView.tsx` so completed `/analyze` payloads immediately display `STATUS: COMPLETED`, `SYNTHESIS: LOCAL HYBRID`, and `EVENT ANALYSIS: HYBRID ML & RULES`.
3. **Sidebar Operator Identity:** Passed `authSession` to `src/components/Sidebar.tsx` so the bottom profile card reflects the signed-in operator's display name and role (`SOC Lead Admin / ADMIN · Backend Live`).
