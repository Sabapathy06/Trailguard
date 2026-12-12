# TrailGuard Integration Handoff — Kevin Security/ML Modules to Pavan FastAPI Backend

**Prepared For:** Pavan (Backend Developer)  
**Prepared By:** Saba (Frontend) & Kevin (Cybersecurity / ML-AI)  
**Date:** 2026-12-11  
**Original Scope Boundary (at handoff time):** Kevin's security/ML modules and Saba's frontend modules had been implemented and verified independently, without modifying Pavan-owned backend files.

---

## Implementation follow-up

The findings and integration steps below describe the pre-integration baseline and are retained as historical handoff context. The backend integration has since been implemented locally: the active API now runs normalization, detection, anomaly scoring, correlation, and hybrid investigation; the incident association/migration issue and duplicate model definitions are fixed; and the auth, ML status/training, alert triage, analyst notes, dry-run SOAR, audit, and generic telemetry routes are mounted. The current backend suite passes all 28 tests using temporary SQLite databases and synthetic fixtures.

Still out of scope for this local MVP are live Wazuh/Sysmon/Suricata collectors, customer telemetry, production deployment and hardening, and a trained model based on validated real/labeled data. Gemini remains optional and unconfigured unless a server-side key is deliberately set. SOAR approvals remain dry-run and never execute response actions.

---

## 1. Baseline issues identified before integration

1. **`backend/app/database.py` Duplicate `incident_events` Definition (CRASHES `POST /api/incidents`):**
   - Lines `77–83` define `incident_events` with `added_at TEXT NOT NULL`.
   - Lines `155–159` declare a second `CREATE TABLE IF NOT EXISTS incident_events` without `added_at` (ignored by SQLite because the table already exists from line 77).
   - Meanwhile, `backend/app/main.py:246` runs `INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)`, causing **`sqlite3.IntegrityError: NOT NULL constraint failed: incident_events.added_at`** and failing `test_incident_create_associations_detail_and_status_history` in `backend/tests/test_api.py` (`16/17`).
   - **Recommended Fix:** Remove the duplicate definition at lines `155–159` and either supply `added_at` in `main.py:246` or default `added_at` in schema/migration.

2. **`backend/app/models.py` Duplicate Pydantic Classes:**
   - Clean up duplicate `IncidentCreate` / `IncidentUpdate` definitions (`lines 194/235` and `208/264`) for schema clarity.

3. **`backend/app/main.py:57` Still Runs `RuleBasedInvestigator()`:**
   - `event_investigator: EventInvestigator = RuleBasedInvestigator()` bypasses all of Kevin's `security/*` and `ml/*` modules.

4. **Frontend routes that were unmounted in the baseline:**
   - `/api/auth/status`, `/api/auth/login`, `/api/auth/bootstrap` (`backend/app/auth.py` exists on disk, unmounted)
   - `/api/ml/status`, `/api/ml/train` (`backend/app/ml/anomaly.py` ready)
   - `/api/soar/queue`, `/api/soar/proposals`, `/api/soar/actions/{id}/approve|reject`
   - `/api/audit`, `/api/incidents/{id}/notes`, `PATCH /api/alerts/{id}`, `/api/events/ingest/telemetry`
   - CORS `allow_headers` in `main.py:43-55` should include `"Authorization"` once RBAC/Bearer routes are mounted.

---

## 2. Original suggested integration approach

### Step A — Upgrade `event_investigator` (`POST /api/events/{event_id}/analyze`)
Replace:
```python
from .analysis import EventInvestigator, RuleBasedInvestigator
event_investigator: EventInvestigator = RuleBasedInvestigator()
```
With:
```python
from .security.investigation import HybridThreatInvestigator, ai_provider_status, hybrid_investigator
event_investigator = hybrid_investigator
```
Pass the active SQLite `connection` to `hybrid_investigator.investigate(event, connection=connection)` inside `/api/events/{event_id}/analyze` so correlation (`security/correlation.py`) and 60-minute host burst velocity (`ml/anomaly.py`) operate with full historical context. Use `investigate_structured(...)` if exposing `severity_rationale`, `evidence_references`, `investigation_status`, and `analysis_method`.

### Step B — Wire Ingest -> Normalize -> Detect -> ML Score -> Correlate Pipeline
On `/api/events/ingest`, `/api/events/ingest/wazuh`, and a new generic endpoint `/api/events/ingest/telemetry`:
1. Call `normalize_wazuh_alert(payload)` or `normalize_generic_source_payload(payload)` (catch `NormalizationError` -> HTTP `400`).
2. Store `telemetry.to_security_event()` in `security_events`.
3. Call `detection = evaluate_detection(telemetry)`.
4. Call `ml_res = anomaly_manager.score_telemetry(telemetry, rule_weight=detection.rule_weight, connection=connection)`.
5. If `detection.should_generate_alert`: insert enriched alert (`host`, `source_tool`, `event_type`, `raw_reference`, `anomaly_score=ml_res.score`, `model_version=ml_res.model_version`).
6. Run `corr = correlate_event(connection, telemetry, detection, ml_res)` and `link_or_create_correlated_incident(connection, telemetry, detection, ml_res, corr, alert_id)`.

### Step C — Expose `/api/ml/*` & AI Health Metadata
Mount routes using existing singleton helpers:
- In `GET /health`: include `"ml": anomaly_manager.get_status()` and `"ai": ai_provider_status()` (the frontend `DashboardView`, `PerformanceView`, and `SettingsView` already detect and render these fields automatically!).
- `GET /api/ml/status` -> `anomaly_manager.get_status()`
- `POST /api/ml/train` -> `anomaly_manager.train_from_database(connection)` (protected by admin RBAC once `auth.py` is mounted).

---

## 3. Environment Variables Expected (Configure in Secret Manager / Hosting Only)

- `TRAILGUARD_DB_PATH` — Persistent SQLite path (e.g. `/var/data/trailguard.db`)
- `TRAILGUARD_MODEL_DIR` — Persistent directory for `iforest_soc_v1.joblib` + metadata JSON
- `GEMINI_API_KEY` — Server-side Google Gemini API key (optional; clean local evidence fallback runs automatically when unset)
- `GEMINI_MODEL` — Optional model override (default `gemini-2.5-flash`)
- `AUTH_SECRET`, `AUTH_ADMIN_USERNAME`, `AUTH_ADMIN_PASSWORD`, `WAZUH_INGEST_TOKEN` — For `auth.py` when mounted
- `VITE_API_BASE_URL` — Set on static frontend Render host once backend HTTPS URL is live

---

## 4. Updated Completion Status (After Saba + Kevin Scope Completion)

| Workstream | Status | Notes |
| :--- | :--- | :--- |
| **Saba (Frontend)** | **~100% of Local Frontend Scope Complete** | `24/24` tests, `tsc --noEmit` (`0`), `vite build`, `npm audit` (`0`), Playwright live/demo/mobile QA complete; Render static redeploy waits on Pavan's live backend URL. |
| **Kevin (Cybersecurity & ML/AI)** | **~100% of Independent Module Scope Complete** | `normalizer.py`, `detection_engine.py`, `correlation.py`, `ml/anomaly.py`, `security/investigation.py`, and `test_security_ml.py` (`5/5` PASS) complete & schema-compatible. |
| **Pavan (Backend)** | **Out-of-Scope / Unmodified Baseline** | FastAPI `main.py` MVP remains unwired to Kevin's modules & has pre-existing `incident_events.added_at` DB bug (`16/17` in `test_api.py`). |
| **End-to-End Backend Wiring** | **Ready for Pavan Merge** | Frontend automatically switches from `Read-Only` / `UNAVAILABLE (404)` cards to full Auth/ML/SOAR/Audit capability as soon as Pavan wires Steps A–C above. |
