# TrailGuard — Production & Local Deployment Guide

**Deployment Topology:** Static React/Vite Frontend (`trailguard-frontend`) + FastAPI Web Service with Persistent Disk (`trailguard-backend`)

---

## 1. Local Full-Stack Execution

### Backend (`FastAPI + Uvicorn`)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
export AUTH_SECRET="replace-with-local-dev-secret-at-least-16-chars"
export GEMINI_API_KEY="YOUR_SERVER_SIDE_GEMINI_KEY"   # Optional: omit for deterministic hybrid fallback
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Frontend (`Vite + React`)
```bash
npm ci
# Set VITE_API_BASE_URL=http://127.0.0.1:8000 in .env.local (optional; can also configure in UI Settings)
npm run dev
```

---

## 2. Render Blueprint Deployment (`render.yaml`)

`render.yaml` at repository root defines both Render services together:

1. **`trailguard-backend` (Python Web Service):**
   - **Build:** `pip install -r backend/requirements.txt`
   - **Start:** `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT` (also defined in `backend/Procfile`)
   - **Health Check:** `/health`
   - **Persistent Disk:** Mount `/var/data` (1 GB+) so SQLite (`TRAILGUARD_DB_PATH=/var/data/trailguard.db`) and trained ML artifacts (`TRAILGUARD_MODEL_DIR=/var/data/models`) survive redeploys.
   - **Required Secrets (Render Dashboard -> Environment):**
     - `AUTH_SECRET` (auto-generated random secret >= 16 chars)
     - `GEMINI_API_KEY` (optional server-side key for Gemini `gemini-4-hydrogen` investigation)
     - `WAZUH_INGEST_TOKEN` (optional shared ingestion token header `X-TrailGuard-Ingest-Token`)
     - `SOAR_WEBHOOK_URL` (optional webhook endpoint for approved dry-run actions)
     - `CORS_ORIGINS` (`https://trailguard-frontend.onrender.com,...`)

2. **`trailguard-frontend` (Static Site):**
   - **Build:** `npm ci && npm run build`
   - **Publish Directory:** `./dist`
   - **Rewrite Rule:** `/* -> /index.html` for client-side SPA routing
   - **Environment Variable:** `VITE_API_BASE_URL=https://<your-trailguard-backend>.onrender.com`

---

## 3. Post-Deploy Verification Checklist

1. `curl -sf https://<backend>/health` returns `"status": "ok"` and SQLite connectivity.
2. Open `https://trailguard-frontend.onrender.com/`, confirm `LIVE BACKEND` indicator is green without CORS console errors.
3. Navigate to **Settings -> Setup Admin Account** to bootstrap the initial Admin via `POST /api/auth/bootstrap`, then click **Train IsolationForest Model**.
4. Optionally enable `TRAILGUARD_REQUIRE_AUTH_FOR_READS="true"` once external dashboards or monitoring clients supply Bearer tokens.
