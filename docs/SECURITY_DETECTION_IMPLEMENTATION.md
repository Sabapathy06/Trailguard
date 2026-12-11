# TrailGuard Security Detection & Telemetry Pipeline (Kevin)

**Workstream Owner:** Kevin – Cybersecurity & Threat Detection (Team Cyberpunk)  
**Modules Documented:**
- `backend/app/security/normalizer.py`
- `backend/app/security/detection_engine.py`
- `backend/app/security/correlation.py`

**Scope Note:** All three modules are completed, schema-compatible with `backend/app/models.py` and `backend/app/database.py`, and verified via `backend/tests/test_security_ml.py`. Wiring them into `backend/app/main.py` is documented in `docs/KEVIN_SECURITY_ML_INTEGRATION_HANDOFF.md`.

---

## 1. Event Normalization (`backend/app/security/normalizer.py`)

Normalizes heterogeneous SOC sources into `NormalizedTelemetry` (`to_security_event()` returns Pavan's canonical `SecurityEvent` Pydantic model):

- **Supported Formats (`normalize_generic_source_payload`, `normalize_wazuh_alert`, `normalize_security_event`):**
  - **Wazuh** (`WazuhAlertInput`): Maps `rule.level` (`0–3` low, `4–7` medium, `8–11` high, `12+` critical), `agent.name`, `rule.id`, `rule.groups`, `data.srcip/dstip`, `data.srcuser/dstuser`, `raw_reference="wazuh:alert:<id>"`.
  - **Sysmon** (`_normalize_sysmon_payload`): Supports `EventID` (`1, 3, 7, 8, 10, 11, 13, 22`), `UtcTime` / `timestamp`, `Computer`, `Image` / `TargetImage` / `CommandLine` / `QueryName`, `SourceIp` / `DestinationIp`, `User` / `SubjectUserName`, `RuleName`.
  - **Suricata** (`_normalize_suricata_payload`): Maps `alert.severity` (`1..4` -> `critical/high/medium/low`), `flow_id`, `sensor`, `src_ip`/`dest_ip`, `alert.signature_id`, `alert.category`.
  - **Canonical `SecurityEvent`**: Preserves explicit fields and enriches extractable indicators.
- **Validation & Anti-Fabrication Guarantees:**
  - Raises explicit `NormalizationError` on non-dict inputs, missing `timestamp`/invalid timezone, blank host/sensor, invalid IPs, or missing signatures/`EventID`.
  - Missing optional fields (`source_ip`, `destination_ip`, `username`, `rule_id`) stay `None` — never fabricated.
  - `extract_valid_ips()` uses Python `ipaddress` to validate IPv4 (including `ip:port`) and IPv6 (including `[ipv6]:port` and `%zone`) while ignoring clock strings such as `10:15:30`.
  - `extract_username()` requires explicit delimiter/whitespace boundaries and skips non-identity stopwords (`_DISALLOWED_USER_TOKENS`).
  - `_build_evidence_references()` excludes placeholder references (`unavailable`, `n/a`, `none`, `unknown`) and captures SHA-256 hashes, process images, and flow metadata when present.

---

## 2. Deterministic Detection & MITRE Mapping (`backend/app/security/detection_engine.py`)

`DetectionEngine` evaluates normalized telemetry deterministically and returns `DetectionResult` containing `matched_rules`, `matched_indicators`, `mitre_phases`, `should_generate_alert`, `effective_severity`, `rule_weight`, `has_raw_evidence`, `confidence_note`, `recommendations`, and `rationale`.

### Built-In Detection Rules (`DETECTION_RULES`)
| Rule ID | Title | MITRE | Base Severity | Weight |
| :--- | :--- | :--- | :---: | :---: |
| `RULE-TG-001` | Authentication Brute Force or Credential Spray | `T1110` (Credential Access) | `high` | `0.78` |
| `RULE-TG-002` | Privilege Escalation or Sudoers Modification | `T1548` (Privilege Escalation) | `critical` | `0.92` |
| `RULE-TG-003` | Suspicious Interpreter or Encoded Command Execution | `T1059` (Execution) | `high` | `0.84` |
| `RULE-TG-004` | Container Breakout or Host Namespace Escape Attempt | `T1611` (Privilege Escalation) | `critical` | `0.95` |
| `RULE-TG-005` | DNS Tunneling or C2 Outbound Beaconing | `T1071` (Command and Control) | `high` | `0.86` |
| `RULE-TG-006` | Credential Dumping or Sensitive Auth Store Access | `T1003` (Credential Access) | `critical` | `0.96` |
| `RULE-TG-007` | Persistence Mechanism via Startup, Cron, or `/dev/shm` | `T1053` (Persistence) | `high` | `0.79` |
| `RULE-TG-008` | Network Reconnaissance or Lateral Movement Probe | `T1021` (Lateral Movement) | `medium` | `0.68` |

### Key Safeguards
- **Configurable Rules:** Supports `DetectionEngine(disabled_rule_ids=..., min_severity=...)`, `register_rule()`, `register_rule_from_dict()`, and `set_rule_enabled()`.
- **Threat-Override Anti-Evasion Guard:** Benign baseline markers (`BENIGN_TEST_MARKERS`) only suppress alerts when `THREAT_OVERRIDE_MARKERS` (e.g., `mimikatz`, `lsass`, `reverse shell`, `docker.sock`, `/etc/shadow`, `encodedcommand`) are **absent**.
- **Missing/Placeholder Evidence Caution:** Flags `has_raw_evidence=False` for `unavailable`/`n/a`/`placeholder` references and injects analyst verification cautions instead of claiming confirmed raw evidence.

---

## 3. Event Correlation & Incident Escalation (`backend/app/security/correlation.py`)

Correlates events within a configurable sliding time window (`CorrelationConfig`: default `60` minutes lookback, `+5` minutes forward skew) via both pure in-memory evaluation (`correlate_telemetry_batch()`) and SQLite persistence (`correlate_event()`, `link_or_create_correlated_incident()`):

- **Correlation Dimensions (`matched_dimensions`):** `host`, `source_ip`, `destination_ip`, `username`, `rule_id`, and `event_type`.
- **Anti-Noise Guard:** Skips declared benign markers, enforces strict window bounds, and restricts standalone `event_type` grouping so unrelated low/benign events on distinct hosts never merge into false incidents.
- **Escalation Conditions (`should_escalate_incident`):**
  1. `critical` effective severity backed by a matched rule; **or**
  2. `len(correlated_event_ids) >= min_correlated_for_escalation` (`2`) with an alert signal; **or**
  3. ML anomaly score `>= ml_escalate_threshold` (`82`) alongside a matched detection rule.
- **SQLite Persistence Fix Alignment:** `link_or_create_correlated_incident()` populates `added_at` on `INSERT OR IGNORE INTO incident_events` and appends structured `incident_timeline` rows safely against `backend/app/database.py`.
