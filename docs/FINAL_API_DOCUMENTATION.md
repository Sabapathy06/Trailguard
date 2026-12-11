# TrailGuard — Final API Documentation

**Base URL (Local):** `http://127.0.0.1:8000`  
**OpenAPI Docs:** `GET /docs`  
**Error Envelope:** Structured JSON `{ "error": { "code": string, "message": string, "details"?: any } }`

---

## 1. System & Health

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Returns FastAPI status, SQLite connectivity, AI provider status (`ai`), and ML model status (`ml`). |
| `GET` | `/api/metrics?range=1h\|24h\|7d` | Optional* | Computes live KPIs (`total_events`, `total_alerts`, severity counts, `active_incidents`, `resolved_incidents`, `timeline_series`, `mean_time_to_triage`) filtered by UTC window. |

\* Reads require Bearer token only if `TRAILGUARD_REQUIRE_AUTH_FOR_READS="true"`.

---

## 2. Authentication & RBAC (`/api/auth/*`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/auth/status` | Public | Returns `bootstrap_required`, `user_count`, `read_auth_required`, `ingest_token_required`. |
| `POST` | `/api/auth/bootstrap` | Public (if 0 users) | Creates initial `admin` user (`scrypt` hash), returns Bearer HMAC-SHA256 token (`409` if admin already exists). |
| `POST` | `/api/auth/login` | Public (rate-limited) | Authenticates credentials (`username`, `password`) and returns `access_token` + user profile. |
| `GET` | `/api/auth/me` | Bearer (`viewer`+) | Returns current authenticated user profile. |
| `POST` | `/api/auth/users` | Bearer (`admin`) | Provisions additional `admin`, `analyst`, or `viewer` operator accounts. |

---

## 3. Telemetry Ingestion & Alerts

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/events/ingest` | Public / Token / Analyst* | Validates strict normalized `SecurityEvent` (`extra="forbid"`, UTC timestamp), runs detection rules (`RULE-TG-001`..`008`), scores via ML (`iforest-soc-v1` or statistical fallback), creates open `Alert`, and runs 60-min correlation. Returns `HTTP 201` (`409` on duplicate `event_id`, `422` on schema error). |
| `POST` | `/api/events/ingest/wazuh` | Optional `X-TrailGuard-Ingest-Token` | Adapts standard Wazuh JSON (`id`, `timestamp`, `agent.name`, `rule.level` 0–15, `rule.description`, `rule.groups`) into normalized event + alert (`WAZUH-<id>`). |
| `POST` | `/api/events/ingest/telemetry` | Optional token | Accepts raw `Wazuh`, `Sysmon`, or `Suricata` telemetry structures and runs full normalization + detection + correlation pipeline. |
| `GET` | `/api/alerts` | Optional* | Supports `limit` (1–100, default 50), `offset`, `severity`, `status`, `host`, `search`. Returns array + headers `X-Total-Count`, `X-Limit`, `X-Offset`. |
| `PATCH` | `/api/alerts/{alert_id}` | Bearer (`analyst`+) | Updates alert triage status (`open`, `investigating`, `proposal_staged`, `triaged`, `false_positive`, `resolved`) and appends audit record. |

---

## 4. Machine Learning & AI Investigation

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/ml/status` | Optional* | Returns active model version, training state, sample count, and holdout synthetic benchmark precision/recall/FPR. |
| `POST` | `/api/ml/train` | Bearer (`admin`) | Trains `IsolationForest` (`iforest-soc-v1`) using stored events + benign baseline pool, persists `.pkl` artifact, updates unscored alerts, and logs audit entry. |
| `POST` | `/api/events/{event_id}/analyze` | Bearer (`analyst`+) or local | Runs ML scoring + rule matching + Gemini (`gemini-4-hydrogen`) explanation (or local hybrid deterministic fallback if `GEMINI_API_KEY` is unconfigured). Persists dossier in `event_analyses`. |
| `GET` | `/api/events/{event_id}/analysis` | Optional* | Retrieves previously stored `EventAnalysis` dossier (`404` if not yet analyzed or event missing). |

---

## 5. Incidents, SOAR Queue & Cryptographic Audit Ledger

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/incidents` | Optional* | Returns enriched incidents with `correlated_event_ids`, chronological `timeline`, and analyst `notes`. |
| `GET` | `/api/incidents/{incident_id}` | Optional* | Retrieves a single hydrated incident dossier (`404` if missing). |
| `POST` | `/api/incidents` | Bearer (`analyst`+) | Manually opens a new incident (`title`, `description`, `severity`, `host`, `assignee`, `linked_event_id`). Returns `HTTP 201`. |
| `PATCH` | `/api/incidents/{incident_id}` | Bearer (`analyst`+) | Updates incident `status` (`open`, `investigating`, `pending_review`, `resolved`), `severity`, `assignee`, and appends timeline entry. |
| `POST` | `/api/incidents/{incident_id}/notes` | Bearer (`analyst`+) | Persists a timestamped analyst note and timeline update on the incident (`HTTP 201`). |
| `GET` | `/api/soar/queue` | Optional* | Lists staged dry-run containment/playbook proposals ordered by newest first. |
| `POST` | `/api/soar/proposals` | Bearer (`analyst`+) | Stages a containment/playbook proposal (`status="pending_approval"`, `execution_mode="dry_run"`). |
| `POST` | `/api/soar/{action_id}/approve` | Bearer (`analyst`+) | Records human-in-the-loop dry-run approval (never auto-executes destructive host isolation; optionally posts webhook if `SOAR_WEBHOOK_URL` set). |
| `POST` | `/api/soar/{action_id}/reject` | Bearer (`analyst`+) | Marks staged proposal `rejected_by_analyst` with optional reason. |
| `GET` | `/api/audit?limit=50` | Bearer (`viewer`+) | Returns hash-chained audit records (`audit_id`, `timestamp`, `actor`, `action`, `target`, `outcome`, `hash`). |
