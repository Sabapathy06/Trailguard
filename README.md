# TrailGuard — Security Operations Center (SOC) Platform

**Team Cyberpunk** | Saba (Frontend) · Pavan (Backend) · Kevin (Cybersecurity & ML/AI)

TrailGuard is an end-to-end Security Operations Center (SOC) platform integrating normalized telemetry ingestion (Wazuh, Sysmon, Suricata, and simulation payloads), deterministic rule-based threat detection with MITRE ATT&CK alignment, `IsolationForest` anomaly scoring (`iforest-soc-v1`), hybrid Gemini / local evidence-grounded investigation, 60-minute cross-event incident correlation, RBAC-protected analyst workflows, dry-run SOAR gating, and a cryptographically hash-chained SQLite audit ledger.

## Repository Structure

```text
├── src/                        # React 19 + TypeScript + Tailwind CSS frontend (Saba)
│   ├── components/             # Sidebar, TopHeader (global search), AuthModal
│   ├── services/               # trailguardApi.ts client, normalizers, RBAC Bearer injection
│   ├── utils/                  # socAnalytics.ts pure calculations & CSV/cache helpers
│   └── views/                  # All 10 SOC views (Dashboard, Alerts, Incidents, AI, Ops, Settings)
├── backend/
│   ├── app/
│   │   ├── main.py             # FastAPI endpoints, SOAR, Audit, Incidents, Alerts, Metrics (Pavan)
│   │   ├── auth.py             # scrypt passwords, HMAC-SHA256 tokens, RBAC, rate limiting
│   │   ├── database.py         # 11-table SQLite schema & additive migrations
│   │   ├── models.py           # Strict Pydantic v2 schemas
│   │   ├── ml/anomaly.py       # scikit-learn IsolationForest training, inference & benchmark (Kevin)
│   │   └── security/           # Normalizer, 8 detection rules, correlation, Gemini/fallback investigation
│   ├── tests/                  # 19 unittest cases (API contract, ML, rules, correlation, RBAC, security)
│   ├── Procfile                # Web process entrypoint for Render / PaaS
│   └── README.md               # Backend-specific setup & contract documentation
├── tests/socAnalytics.test.ts  # 23 frontend unit & FastAPI contract tests
├── docs/                       # Day 1–Day 7 engineering reports, architecture & QA evidence
├── render.yaml                 # Render full-stack Blueprint (backend + static frontend)
└── .env.example                # Non-secret environment variable template
```

## Quick Start (Local Full Stack)

### 1. Start the FastAPI Backend

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
TRAILGUARD_AUTH_SECRET="local-dev-secret-min-16-chars" \
  .venv/bin/uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### 2. Start the React/Vite Frontend

```bash
npm ci
# Optionally create .env.local with VITE_API_BASE_URL=http://127.0.0.1:8000
# Or set the Backend URL dynamically inside Settings -> FastAPI Backend Base URL
npm run dev
```

### 3. First-Time Operator Flow

1. Open **Settings**, verify `http://127.0.0.1:8000` health (`CONNECTED`), click **Setup Admin Account** to bootstrap the initial Admin via `POST /api/auth/bootstrap`, and click **Train IsolationForest Model**.
2. Use **Simulation lab** to ingest test events (`POST /api/events/ingest`), inspect alerts in **Threat detection**, run ML/AI dossiers in **AI investigation**, triage correlated incidents in **Incidents**, approve dry-run containment in **Response queue**, and audit every action in **Audit trail**.

## Automated Verification Suites

```bash
# Backend unit, ML, correlation, and security tests (19 tests)
.venv/bin/python -m unittest discover -s backend/tests -v

# Frontend TypeScript check, analytics + contract tests (23 tests), and production bundle
npm run lint
npm test
npm run build
```

## Documentation Index (`/docs`)

- [`docs/FINAL_PROJECT_COMPLETION_REPORT.md`](docs/FINAL_PROJECT_COMPLETION_REPORT.md)
- [`docs/FINAL_API_DOCUMENTATION.md`](docs/FINAL_API_DOCUMENTATION.md)
- [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md)
- [`docs/ML_AI_IMPLEMENTATION.md`](docs/ML_AI_IMPLEMENTATION.md)
- [`docs/END_TO_END_TEST_REPORT.md`](docs/END_TO_END_TEST_REPORT.md)
- [`docs/DEPLOYMENT_GUIDE.md`](docs/DEPLOYMENT_GUIDE.md)
- [`docs/FINAL_DAY1_TO_DAY7_COMPLETE_PROJECT_AUDIT.md`](docs/FINAL_DAY1_TO_DAY7_COMPLETE_PROJECT_AUDIT.md)
