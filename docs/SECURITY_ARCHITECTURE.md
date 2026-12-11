# TrailGuard — Security Architecture & Controls

**Owner:** Kevin (Cybersecurity & ML/AI) & Pavan (Backend Security Controls)  
**Scope:** Application security, authentication, telemetry normalization, MITRE ATT&CK detection rules, correlation, SOAR safety gates, and audit integrity.

---

## 1. Threat Model & Trust Boundaries

1. **Browser Client <-> FastAPI API (`CORS` + Bearer Auth):**
   - Untrusted inputs entering from the UI or external webhooks pass strict Pydantic v2 validation (`extra="forbid"`, UTC ISO-8601 timezone enforcement, explicit severity enums).
   - Sensitive credentials (`GEMINI_API_KEY`, `AUTH_SECRET`, `WAZUH_INGEST_TOKEN`, `SOAR_WEBHOOK_URL`) live strictly in server environment variables and are never exposed via Vite `VITE_*` variables or API responses.
2. **External Telemetry Ingest Boundary:**
   - Optional shared secret header `X-TrailGuard-Ingest-Token` (`WAZUH_INGEST_TOKEN`) uses constant-time comparison (`hmac.compare_digest`) to authenticate machine telemetry pushers.
   - URL validation in frontend Settings enforces explicit `http:`/`https:` schemes and blocks embedded Basic-Auth credentials (`username:password@host`).
3. **Database Query Safety:**
   - All SQLite queries use parameterized `?` bindings (`sqlite3.Connection`), eliminating SQL injection vectors across filters, search, pagination, and writes.
   - `PRAGMA foreign_keys = ON` preserves relational integrity across events, alerts, incidents, analyses, SOAR actions, and notes.

---

## 2. Authentication, RBAC & Abuse Protection (`backend/app/auth.py`)

- **Password Storage:** `hashlib.scrypt` (`N=16384, r=8, p=1`) with 16-byte cryptographic random salt (`os.urandom`), verified via `hmac.compare_digest`.
- **Stateless Bearer Tokens:** HMAC-SHA256 signed JSON payloads containing `sub`, `username`, `role`, and `exp` (24-hour TTL), validated with constant-time signature checks.
- **Role-Based Access Control (`RBAC`):**
  - `viewer`: Read access to authenticated audit logs (`/api/audit`) and profile (`/api/auth/me`); blocked (`403 Forbidden`) from all state mutations.
  - `analyst`: Full triage writes (`PATCH /api/alerts/{id}`, `POST/PATCH /api/incidents/*`, `/notes`, `/api/events/{id}/analyze`, `/api/soar/*` dry-run staging & approvals).
  - `admin`: All `analyst` privileges plus ML retraining (`POST /api/ml/train`) and user provisioning (`POST /api/auth/users`).
- **Sliding-Window Rate Limiting:** Per-client IP / key rate limiting on login (`10 req / 60s`), ingestion (`120 req / 60s`), and AI analysis (`30 req / 60s`) returning `HTTP 429`.

---

## 3. Detection Rules & MITRE ATT&CK Coverage (`backend/app/security/detection_engine.py`)

| Rule ID | Title | MITRE Tactic | MITRE Technique |
| :--- | :--- | :--- | :--- |
| `RULE-TG-001` | Credential Brute Force / SSH Spray | Credential Access | `T1110` Brute Force |
| `RULE-TG-002` | Privilege Escalation or Sudoers Modification | Privilege Escalation | `T1548` Abuse Elevation Control Mechanism |
| `RULE-TG-003` | Suspicious Shell / Encoded Command Execution | Execution | `T1059` Command and Scripting Interpreter |
| `RULE-TG-004` | Container Escape or Privileged Mount Probe | Privilege Escalation | `T1611` Escape to Host |
| `RULE-TG-005` | Suspicious Outbound C2 Beacon or Tunnel | Command and Control | `T1071` Application Layer Protocol |
| `RULE-TG-006` | Credential Dumping / LSASS or Shadow Access | Credential Access | `T1003` OS Credential Dumping |
| `RULE-TG-007` | Persistence via Cron, Scheduled Task, or Service | Persistence | `T1053` Scheduled Task/Job |
| `RULE-TG-008` | Lateral Movement over SSH, RDP, SMB, or WinRM | Lateral Movement | `T1021` Remote Services |

**Benign Non-Activity Guard:** Events containing explicit benign/baseline markers (`routine health`, `no threat`, `normal activity`, `baseline verified`) do not trigger escalating attack rules (`matched_rules=[]`).

---

## 4. Incident Correlation, SOAR Safety & Audit Ledger

- **Correlation (`correlation.py`):** Groups matching host events within a rolling **60-minute** window, escalating severity cleanly without inflating false positives and recording timeline transitions (`Incident Opened`, `Correlated Signal Linked`).
- **Human-in-the-Loop SOAR Safety Gate:** Staging or approving containment proposals (`Isolate Host`, `Revoke Session`, `Block IP`) executes strictly in `dry_run` mode (`APPROVED DRY-RUN`) unless explicitly bridged to an authorized external webhook (`SOAR_WEBHOOK_URL`), guaranteeing zero unintended host disruption.
- **Cryptographic Audit Chain (`audit_logs`):** Every entry computes `SHA-256(previous_hash | audit_id | timestamp | actor | action | target | outcome)`, allowing tamper verification along the entire operational sequence.
