# TrailGuard — Machine Learning & AI Investigation Implementation

**Modules:** `backend/app/ml/anomaly.py`, `backend/app/security/investigation.py`, `src/views/AiInvestigationView.tsx`

---

## 1. Anomaly Detection Pipeline (`iforest-soc-v1`)

TrailGuard separates **Threat Severity** (rule/source priority) from **ML-Derived Anomaly Score** (`0–100` statistical behavioral deviation — explicitly labeled *"Not a confirmed attack"*).

### Feature Engineering (`extract_features`)
Every normalized event extracts a 10-dimensional numerical feature vector:
1. `severity_rank`: Normalized severity ordinal (`low=1`, `medium=2`, `high=3`, `critical=4`)
2. `source_code`: Telemetry source tool (`Wazuh=1`, `Sysmon=2`, `Suricata=3`)
3. `hour_utc`: Normalized UTC hour (`0.0–1.0`)
4. `has_external_ip`: Non-RFC1918 public IP presence (`0.0` / `1.0`)
5. `is_sudo_priv`: Privilege escalation / sudoers keywords (`0.0` / `1.0`)
6. `is_brute_force`: Authentication spray / failed login indicators (`0.0` / `1.0`)
7. `is_lateral_or_c2`: Lateral movement or outbound beacon indicators (`0.0` / `1.0`)
8. `recent_host_count`: Rolling count of events for the same host (burst activity)
9. `desc_length_norm`: Normalized description payload complexity
10. `is_simulated`: Flag distinguishing synthetic simulation lab events from live ingest

### Model Lifecycle
- **Pre-Training State:** Prior to `POST /api/ml/train`, events are scored transparently via `provisional-statistical-v1` (non-fabricated statistical heuristic), visibly identified in the UI.
- **Trained Model (`POST /api/ml/train`):** Fits a `scikit-learn` `IsolationForest(n_estimators=120, contamination=0.18, random_state=42)` across stored SQLite events combined with a labeled benign baseline distribution, persists `iforest.pkl` + `vectorizer_meta.json`, records metadata in `ml_models`, and backfills alert anomaly scores cleanly.

### Observed Synthetic Holdout Benchmark
Verified directly via `backend.app.ml.anomaly.evaluate_on_benchmark()` (`40` holdout fixtures: `25` benign, `15` attack):
- **True Positives:** `13` | **False Positives:** `2`
- **True Negatives:** `23` | **False Negatives:** `2`
- **Precision:** `0.8667` (`86.67%`)
- **Recall:** `0.8667` (`86.67%`)
- **False Positive Rate:** `0.08` (`8.0%`)

---

## 2. Hybrid AI Investigation (`POST /api/events/{event_id}/analyze`)

1. **Server-Side Gemini Mode (when `GEMINI_API_KEY` is configured):**
   - Calls `https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent` with grounded event telemetry, ML anomaly deviation score, matched MITRE ATT&CK rules, and correlated entity history.
   - Parses structured `explanation`, `confidence`, and `recommendations`, marking `is_ai_generated=true` (`POST /api/events/{id}/analyze: GEMINI LIVE`).
2. **Local Hybrid Evidence Synthesis Fallback (when `GEMINI_API_KEY` is unset/placeholder):**
   - Combines ML score (`iforest-soc-v1` / `provisional-statistical-v1`), matched rule IDs, MITRE ATT&CK phases, host/source/raw-reference evidence, and correlated event IDs into a deterministic narrative (`is_ai_generated=false`, `provider_status="unconfigured"`).
   - Frontend `AiInvestigationView.tsx` renders `SYNTHESIS: LOCAL HYBRID`, `EVENT ANALYSIS: HYBRID ML & RULES`, `STATUS: COMPLETED`, and never mislabels fallback output as an external Gemini LLM response.
