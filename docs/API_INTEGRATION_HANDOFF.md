# TrailGuard Backend API Integration Handoff

> Historical frontend proposal. The implemented backend contract, current CORS policy, local startup steps, and known deployment limitations are documented in [Day 7 Backend Demo Runbook](DAY7_BACKEND_DEMO.md); use that runbook as the source of truth.

- **Prepared By**: Saba (Frontend Development)
- **Target Consumer**: Pavan (Python / FastAPI Backend Development)
- **Frontend Service Module**: `/src/services/trailguardApi.ts`
- **Shared Contracts**: `/src/types/soc.ts`

---

## 1. Environment & CORS Requirements

### Frontend Configuration
- Production builds inject `VITE_API_BASE_URL` at build time (via Render environment variables) without trailing slash (e.g., `https://trailguard-backend.onrender.com`).
- Leave `VITE_API_BASE_URL` empty (`""`) when deploying the frontend standalone so Demo Mode fallback stays active without firing failed `localhost` requests.
- **Never** set `VITE_API_BASE_URL` to `http://localhost:...` in Render production environment variables.

### Required FastAPI CORS Configuration
When hosted on Render (`https://trailguard-frontend.onrender.com`) or during local development (`http://localhost:3000`), FastAPI must allow browser preflight and JSON requests:
- `allow_origins`: `["https://trailguard-frontend.onrender.com", "http://localhost:3000", "http://localhost:5173"]`
- `allow_methods`: `["GET", "POST", "PATCH", "OPTIONS"]`
- `allow_headers`: `["Content-Type", "Authorization"]`

---

## 2. Expected Endpoint Contracts

> **Note**: All endpoints below are **proposed contracts** prepared on the frontend with `2500ms` request timeouts and Demo Mode fallbacks. Live backend connectivity has not yet been tested against a deployed FastAPI server.

### `GET /health`
Used by `checkHealth()` on initial load, manual refresh, and Settings probes.

**Expected Response (`200 OK`)**:
```json
{
  "status": "ok",
  "service_name": "TrailGuard FastAPI Backend",
  "connection_status": "connected",
  "last_updated": "2025-05-18T14:35:00Z"
}
```
*Minimum accepted*: Any `2xx` JSON response marks `connectionState: "connected"`; missing `service_name` or `last_updated` defaults cleanly on the client.

---

### `GET /api/metrics?range={1h|24h|7d}`
Used by `fetchMetrics()` for Dashboard KPI cards and time-windowed visualizations.

**Expected Response (`200 OK`)**:
```json
{
  "total_events": 1240,
  "total_alerts": 42,
  "critical_alerts": 3,
  "high_alerts": 11,
  "medium_alerts": 16,
  "low_alerts": 12,
  "activeIncidents": 4,
  "resolvedIncidents": 9,
  "anomaliesScored": 18,
  "suppressedCount": 6,
  "suppressionRatePct": "14.3",
  "meanTimeToTriage": "4m 12s",
  "lastUpdated": "14:35:00 UTC"
}
```
*Frontend Normalization Guarantee*: If the backend initially returns only the 6 core integer counts (`total_events`, `total_alerts`, `critical_alerts`, `high_alerts`, `medium_alerts`, `low_alerts`), `normalizeMetricsFromApi()` automatically computes `severityCounts`, `donutSegments`, and fallback `timelineSeries`.

---

### `GET /api/alerts`
Used by `fetchAlerts()` for Security Alerts & Detection Stream, Recent Security Activity, and Global Search (`⌘K`).

**Expected Response (`200 OK`)**: JSON array of `SecurityEvent` / `Alert` objects:
```json
[
  {
    "event_id": "EVT-92810-TG",
    "timestamp": "2025-05-18 14:32:05",
    "host": "auth-srv-us-east.corp",
    "source_tool": "auditd/syslog",
    "event_type": "Privilege Escalation Attempt",
    "severity": "critical",
    "description": "Repeated sudo auth failure followed by unexpected UID=0 shell spawn",
    "raw_reference": "ref:syslog_auth_log_4091",
    "status": "active"
  }
]
```
*Allowed enums*:
- `severity`: `"critical" | "high" | "medium" | "low"` (case-insensitive normalized)
- `status` (optional): `"active" | "triaged" | "false_positive" | "proposal_staged"`

---

### `GET /api/incidents`
Used by `fetchIncidents()` for Dashboard Incident Overview and Incident Management & Triage.

**Expected Response (`200 OK`)**: JSON array of `Incident` objects:
```json
[
  {
    "incident_id": "INC-2025-0891",
    "title": "INC-2025-0891: Distributed Brute Force & Kerberoasting",
    "severity": "critical",
    "status": "investigating",
    "timestamp": "2025-05-18 14:10:02 UTC",
    "description": "High-frequency Kerberos TGS-REQ SPN sweep combined with LSASS memory read and Pass-the-Ticket RPC traffic targeting AD-DC01.",
    "primaryHost": "AD-DC01.corp.internal",
    "assignee": "SOC Analyst Tier 1"
  }
]
```
*Allowed enums*:
- `status`: `"open" | "investigating" | "pending" | "resolved"`
- Missing `timeline`, `signals`, or `scope` fields are hydrated with safe defaults by `normalizeIncidentFromApi()`.

---

### Forward Compatibility Endpoints (Already Wired with Fallback)
- `POST /api/events/ingest`: Accepts a `SecurityEvent` payload from **Simulate Ingest** / **Simulation Lab**.
- `POST /api/events/{event_id}/analyze`: Accepts an event ID from **AI Investigation** (`Re-correlate`) and returns a `ThreatAnalysis` dossier.

---

## 3. Open Backend Integration Dependencies
1. Deployed HTTPS FastAPI base URL for Render `VITE_API_BASE_URL` environment variable.
2. FastAPI CORS middleware configured for `https://trailguard-frontend.onrender.com`.
3. Implementation of `GET /health`, `GET /api/metrics`, `GET /api/alerts`, and `GET /api/incidents` matching the schemas above.
4. Day 3+ scope (future): Persistent triage state mutations (`PATCH /api/alerts/{id}`, `PATCH /api/incidents/{id}`) and SOAR action execution (`POST /api/soar/execute`).
