# TrailGuard Frontend — Day 1 Project Analysis & UI Audit

- **Project**: TrailGuard — AI-Powered Cybersecurity Monitoring & Protection (`TEAM: CYBERPUNK`)
- **Role**: SABA – Frontend Development
- **Target Repository**: `https://github.com/Sabapathy06/Trailguard` (`main`)
- **Live Render Frontend**: `https://trailguard-frontend.onrender.com/`
- **Scope**: Day 1 Audit & Setup Baseline (strictly scoped to Day 1 + Day 2; no Day 3 changes started)

---

## 1. Repository & Build Architecture

### Framework & Toolchain
- **UI Framework**: React `^19.0.1` + TypeScript `^7.0.2` (SPA via Vite `^8.3.0`, resolved `8.4.0`)
- **Styling**: Tailwind CSS `^4.3.3` via `@tailwindcss/vite` + CSS variables in `/src/index.css` (`Inter` UI + `JetBrains Mono` telemetry + Material Symbols Outlined)
- **Animation & Icons**: `motion` (`^12.23.24`), `lucide-react` (`^0.546.0`), Material Symbols Outlined
- **Testing & Runner**: Node built-in test runner (`node:test`) executed via `tsx` (`^4.21.0`) on `/tests/socAnalytics.test.ts`
- **Entry Points**: `/index.html`, `/src/main.tsx`, `/src/App.tsx`

### Complete Source Tree
- `/.env.example` — Environment template defining `GEMINI_API_KEY`, `APP_URL`, and `VITE_API_BASE_URL` (default empty `""` for safe production Demo Mode fallback)
- `/design/` — Stitch HTML visual references (`TrailGuard_-_Security_Overview_Dashboard.html`, `TrailGuard_-_Security_Alerts___Detection.html`, `TrailGuard_-_Incident_Management___Triage.html`, `TrailGuard_-_AI_Investigation___Threat_Detail.html`, `prompt.txt`)
- `/src/assets/images/` — Local visual evidence assets (`heap_corruption_dump_1796038345282.jpg`, `lateral_probe_trace_1796038343682.jpg`)
- `/src/components/` — `Sidebar.tsx`, `TopHeader.tsx`
- `/src/data/` — `mockSocData.ts`
- `/src/services/` — `trailguardApi.ts`
- `/src/types/` — `soc.ts`
- `/src/utils/` — `socAnalytics.ts`
- `/src/views/` — `DashboardView.tsx`, `AlertsView.tsx`, `IncidentsView.tsx`, `AiInvestigationView.tsx`, `OperationsViews.tsx`
- `/tests/` — `socAnalytics.test.ts`
- `/docs/screenshots/` — Captured desktop (`1440×900`) baseline screenshots

---

## 2. Complete UI Inventory

### Global Shell & Navigation (`Sidebar.tsx`, `TopHeader.tsx`)
State-driven SPA navigation across **10 views** (`NavSection` union in `/src/types/soc.ts`):

| Group | NavSection ID | Label | Primary Component | Stitch Design Reference |
| --- | --- | --- | --- | --- |
| OVERVIEW | `dashboard` | Dashboard | `DashboardView.tsx` | `TrailGuard_-_Security_Overview_Dashboard.html` |
| OVERVIEW | `threat-detection` | Threat detection | `AlertsView.tsx` | `TrailGuard_-_Security_Alerts___Detection.html` |
| OVERVIEW | `incidents` | Incidents | `IncidentsView.tsx` | `TrailGuard_-_Incident_Management___Triage.html` |
| OVERVIEW | `ai-investigation` | AI investigation | `AiInvestigationView.tsx` | `TrailGuard_-_AI_Investigation___Threat_Detail.html` |
| OPERATIONS | `simulation-lab` | Simulation lab | `SimulationLabView` (`OperationsViews.tsx`) | Derived SOC workspace |
| OPERATIONS | `response-queue` | Response queue | `ResponseQueueView` (`OperationsViews.tsx`) | Derived SOC workspace |
| OPERATIONS | `log-management` | Log management | `LogManagementView` (`OperationsViews.tsx`) | Derived SOC workspace |
| OPERATIONS | `performance` | Performance | `PerformanceView` (`OperationsViews.tsx`) | Derived SOC workspace |
| OPERATIONS | `audit-trail` | Audit trail | `AuditTrailView` (`OperationsViews.tsx`) | Derived SOC workspace |
| SYSTEM | `settings` | Settings | `SettingsView` (`OperationsViews.tsx`) | Derived SOC workspace |

### Reusable Components & Global Interactions
- **Sidebar (`src/components/Sidebar.tsx`)**:
  - Brand lockup (`trailguard / SECURITY OPERATIONS`), mobile drawer backdrop & close button.
  - **Tenant Switcher dropdown** (`TENANTS`: `TG TECHgium SOC`, `FIN-PROD-01`, `EDGE-EU-WEST`).
  - **10 section buttons** with active indicator (`aria-current="page"`).
  - **Live Backend Connection Indicator** (`Disconnected · Demo Data` / `FastAPI Backend Connected`) + Analyst Profile card routing to `performance` / `settings`.
- **Top Header (`src/components/TopHeader.tsx`)**:
  - Mobile menu button (`lg:hidden`), clickable breadcrumb (`Workspace / <Active Section>`).
  - **Global Search Bar (`⌘K` / `Ctrl+K`)**: Queries across active alerts (`event_id`, `event_type`, `title`, `host`, `source_tool`, `raw_reference`), incidents (`id`, `title`, `primaryHost`, `statusLabel`, `tactics`), and unique hostnames, with keyboard navigation (`ArrowUp`, `ArrowDown`, `Enter`, `Escape`).
  - **Theme Switcher**: Toggles `.dark` class on `document.documentElement` (`dark` vs high-contrast `light` mode) persisted in `localStorage['trailguard-theme']`.
  - **Connection Status Pill**: Opens `Settings` view or displays `Disconnected · Demo Data` / `Backend Live`.
  - **Notifications Popover**: Lists critical/high alerts and jumps directly to alert inspection.

### Page-by-Page Component & Interaction Inventory
1. **Security Overview (`DashboardView.tsx`)**:
   - Header controls: Time range segmented filter (`1h`, `24h`, `7d`), `DEMO · NOT LIVE` / `LIVE BACKEND` pill, `Refresh` button.
   - Disconnected/error banner with `Dismiss` and `Check /health` action.
   - 4 KPI Cards (`Total alerts`, `Critical alerts`, `Active incidents`, `Resolved incidents`) + loading skeletons (`aria-label="Loading dashboard metrics"`).
   - **Alert Activity SVG Line/Area Chart** (`timelineSeries` computed across 6 time buckets, peak spike highlight).
   - **Severity Distribution Donut Chart** (`donutSegments`: Critical / High / Medium / Low percentages + SVG stroke offsets).
   - **Incident Overview Panel** (top 3 active/resolved incidents linking to `IncidentsView`) and **Recent Security Activity Panel** (top 3 events displaying `event_type`, `severity` badge, `description`, `event_id · host · source_tool`, and `timestamp`).
   - **Interactive 6-Stage Monitoring Pipeline Strip**: `Collect` → `Normalize` → `Detect` → `Correlate` → `Investigate` → `Respond`.
2. **Security Alerts & Detection Stream (`AlertsView.tsx`)**:
   - Action bar: `Export CSV`, `Simulate Ingest` (calls `POST /api/events/ingest` or appends labelled sample event), `Retry`, Polling indicator.
   - 4 Summary KPI cards (`Total Events Loaded`, `Critical & High Alerts`, `Anomalies Scored (≥70)`, `Suppressed / Nominal`).
   - Category tabs (`All Events`, `Requires Review`, `Suppressed / Noise`, `Simulation Events`).
   - Filter bar: Search input (`event_id`, `host`, `source_tool`, `raw_reference`, `CVE`), Severity dropdown, Source Tool dropdown, Host dropdown, Time window dropdown, `Reset Filters` button.
   - Sortable & paginated table (`severity`, `timestamp`, `host`, `anomalyScore`), expandable `SecurityEvent` attribute inspector (`originIp`, `userTarget`, `targetProcess`, `spawnedChild`, `sessionTty`, `dataOrigin`, MITRE ATT&CK cards, raw JSON payload), and triage staging buttons (`Stage Isolation`, `Stage Session Review`, `Mark False Positive`, `Investigate`).
   - Loading skeleton rows (`isLoading`), empty filter state (`Reset Filters`), and fallback notice banner (`Retry`).
3. **Incident Management & Triage (`IncidentsView.tsx`)**:
   - Status filter pills (`All`, `Open`, `Under Investigation`, `Pending Review`, `Resolved`), Severity & Assignee dropdowns, Search bar, Hot Vector quick-filter chips, `Create Manual Incident` modal, `Retry` banner.
   - Left master list of incident cards displaying `incident_id`, `title`, `priority`, `statusLabel`, `timestamp`, `description`, `primaryHost`, and correlated signal count.
   - Right dossier workspace: Blast radius header, 4 scope telemetry tiles, `Correlated Event Sequence` timeline, `Correlated Signals` table (`eventId`, `timestamp`, `host`, `sourceTool`, `severity`, `rawReference`), and Triage Playbook staging controls (`Stage Host Isolation`, `Acknowledge & Assign`, `Update Status`, `Close Incident`).
   - Loading skeletons, empty-list state, and empty-filter state (`Reset Filters`).
4. **AI Threat Investigation & Evidence Analysis (`AiInvestigationView.tsx`)**:
   - Dossier selector dropdown, `MODEL`, `ANALYSIS CONFIDENCE`, connection status pill, non-deterministic AI hypothesis banner with `Retry API` button, `Re-correlate` action calling `POST /api/events/{id}/analyze`.
   - Anomaly Score deviation meter, Rule Classification & Triage Hypothesis, AI-Generated Narrative paragraphs, Forensic Artifacts (`heap_corruption_dump_*.jpg`, `lateral_probe_trace_*.jpg`), Blast Radius 3-Node Map, MITRE ATT&CK v14.1 alignment phases, and Raw Telemetry Evidence table.
5. **Operations & System Views (`OperationsViews.tsx`)**:
   - `SimulationLabView`: Attack scenario presets triggering `handleSimulateIngest`.
   - `ResponseQueueView`: Staged dry-run containment proposals awaiting FastAPI SOAR execution.
   - `LogManagementView`: Sensor ingestor sources & log retention overview.
   - `PerformanceView`: Per-tool health diagnostics (`systemStatus.tools`) and client latency metrics.
   - `AuditTrailView`: Append-only analyst/API audit log (`AUD-*`).
   - `SettingsView`: High-contrast theme toggle, `VITE_API_BASE_URL` runtime override input + `Apply & Probe Backend` / `Test GET /health`, auto-refresh toggle.

---

## 3. Hardcoded / Placeholder / Demo Data Audit

All static demonstration data is isolated cleanly inside `/src/data/mockSocData.ts`:
- `TENANTS` (3 SOC workspaces)
- `INITIAL_ALERTS` (9 normalized `Alert` records: `EVT-92810-TG` through `EVT-92802-TG`, including 1 simulated entry `EVT-92803-TG`)
- `INITIAL_INCIDENTS` (4 `Incident` dossiers: `INC-2025-0891`, `INC-2025-0889`, `INC-2025-0884`, `INC-2025-0872`)
- `INVESTIGATION_CASES` (pre-built `ThreatAnalysis` dossiers keyed by `EVT-92810-TG`, `EVT-92809-TG`, `EVT-92807-TG`)
- `INITIAL_RESPONSE_QUEUE` (3 staged dry-run proposals)
- `INITIAL_AUDIT_LOG` (4 initial audit entries)
- `FORENSIC_ARTIFACTS` (2 local diagnostic image metadata entries)

**Compliance Verification**:
- No view hardcodes fake security stats directly in JSX; KPI numbers, severity donut offsets, and chart buckets in `DashboardView.tsx` are computed from live or fallback `alerts` + `incidents` via `computeDashboardMetrics()` (`/src/utils/socAnalytics.ts`).
- When the backend is disconnected, every affected view surfaces explicit `DEMO · NOT LIVE` / `Demo Sample` / `Backend Disconnected` indicators so sample data is never misrepresented as real detections.

---

## 4. Baseline Screenshots & Deployment Configuration

### Baseline Screenshots Captured
Verified at `1440×900` in headless Chromium (`playwright-cli`):
- `/docs/screenshots/dashboard.png` — Security Overview Dashboard (`9` demo alerts, KPI cards, chart, donut, Recent Security Activity, disconnected banner)
- `/docs/screenshots/alerts.png` — Security Alerts & Detection Stream (9 rows, expanded `EVT-92810-TG` attribute & MITRE drawer, `Retry` banner)
- `/docs/screenshots/incidents.png` — Incident Management & Triage (`INC-2025-0891` selected, correlated event sequence, `Retry` banner)
- `/docs/screenshots/ai-investigation.png` — AI Threat Investigation & Evidence Analysis (`EVT-92810-TG` dossier, blast radius map, MITRE ATT&CK phases, `Retry API` banner)

### Deployment & Dependency Status (Render)
- **Deployment Target**: Render Static Site (`npm install && npm run build`, publish directory `dist/`).
- **Resolved Dependency Conflict**: `/package.json` updated `esbuild` from `^0.25.0` to `^0.28.0` (matching Vite `8.4.0`'s internal `esbuild@^0.27.0` requirement) with `"engines": { "node": "^20.19.0 || >=22.12.0" }`, and `/package-lock.json` was regenerated cleanly (`0 vulnerabilities`, `npm ci --dry-run` passing).
- **Environment Hygiene**: `/.env.example` keeps `VITE_API_BASE_URL=""` by default so production builds never hardcode or fall back to `localhost`.
- **GitHub / Branch Note**: This workspace container does not contain a `.git` directory (`git status` reports `not a git repository`). Backup branching (`feature/day1-day2-frontend-completion`) and pushing to `https://github.com/Sabapathy06/Trailguard` (`main`) must be performed from a cloned Git working tree with repository push credentials.
