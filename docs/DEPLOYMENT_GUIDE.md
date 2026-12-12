# TrailGuard — Production & Local Deployment Guide

**Deployment Topology:** Static React/Vite Frontend (`trailguard-frontend`) + FastAPI Web Service (`trailguard-fastapi`, free tier)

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

1. **`trailguard-fastapi` (Python Web Service, Free plan):**
   - **Build:** `pip install -r backend/requirements.txt`
   - **Start:** `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT` (also defined in `backend/Procfile`)
   - **Health Check:** `/health`
   - **Storage:** SQLite (`/tmp/trailguard.db`) and ML artifacts (`/tmp/trailguard-models`) are ephemeral on the Free plan. Records and trained models may be lost when the service restarts, redeploys, or spins down. Use persistent storage only if you intentionally move to a paid plan.
   - **CORS Origins:** `https://trailguard-frontend.onrender.com` and local Vite development origins (`localhost`/`127.0.0.1`, ports 3000/5173).
   - **Required Secrets (Render Dashboard -> Environment):**
     - `AUTH_SECRET` (auto-generated random secret >= 16 chars)
     - `AUTH_ADMIN_USERNAME` and `AUTH_ADMIN_PASSWORD` (required to create the initial admin)
     - `WAZUH_INGEST_TOKEN` (required shared ingestion token; send as `X-Ingest-Token`)
     - `GEMINI_API_KEY` (optional server-side key for Gemini investigation)
     - `SOAR_WEBHOOK_URL` (optional webhook endpoint for approved dry-run actions)
     - `CORS_ORIGINS` (set by the Blueprint; include only trusted frontend origins)

2. **`trailguard-frontend` (Static Site):**
   - **Build:** `npm ci && npm run build`
   - **Publish Directory:** `./dist`
   - **Rewrite Rule:** `/* -> /index.html` for client-side SPA routing
   - **Environment Variable:** `VITE_API_BASE_URL=https://trailguard-fastapi.onrender.com`

The existing `trailguard-backend.onrender.com` service returned a non-FastAPI response during verification (`/health` and `/openapi.json` returned 404). Keep it unchanged while deploying this separate service. In Render, create/sync the Blueprint from this repository's `render.yaml`, set the required secrets, and confirm the new service's `/health` returns `200` before using it. Free web services can have cold starts, and their local files are not durable.

---

## 3. Post-Deploy Verification Checklist

1. `curl -sf https://trailguard-fastapi.onrender.com/health` returns `"status": "ok"` and SQLite connectivity.
2. Open `https://trailguard-frontend.onrender.com/`, confirm `LIVE BACKEND` indicator is green without CORS console errors.
3. Navigate to **Settings -> Setup Admin Account** to bootstrap the initial Admin via `POST /api/auth/bootstrap`, then click **Train IsolationForest Model**.
4. Optionally enable `TRAILGUARD_REQUIRE_AUTH_FOR_READS="true"` once external dashboards or monitoring clients supply Bearer tokens.
