# TrailGuard ML Anomaly Detection Implementation (Kevin)

**Workstream Owner:** Kevin – Cybersecurity & ML/AI (Team Cyberpunk)  
**Primary Module:** `backend/app/ml/anomaly.py`  
**Artifact / Model ID:** `iforest-soc-v1` (`scikit-learn` `StandardScaler` + `IsolationForest`, `joblib` bundle)  
**Cold-Start Baseline:** `provisional-statistical-v1` (explicitly marked `is_provisional=True`, `model_state="untrained_provisional"`)

---

## 1. Feature Extraction (`extract_features` & `FEATURE_NAMES`)

Every `NormalizedTelemetry` event is validated via `validate_telemetry_for_ml()` (rejecting blank host/source, invalid severities, timezone-naive timestamps, out-of-range `rule_weight`, or negative `recent_host_events`) and converted into an 8-element finite feature vector:

| Index | Feature Name | Definition & Bounds |
| :-: | :--- | :--- |
| `0` | `severity_ord` | `low=1.0`, `medium=2.0`, `high=3.0`, `critical=4.0` |
| `1` | `source_tool_code` | `wazuh=1.0`, `sysmon=2.0`, `suricata=3.0` |
| `2` | `off_hours_flag` | `1.0` if UTC hour `< 6` or `>= 21`, else `0.0` |
| `3` | `desc_length_norm` | `min(len(description), 1000) / 1000.0` |
| `4` | `has_external_ip` | `1.0` if `source_ip` or `destination_ip` is public/non-private via `ipaddress` |
| `5` | `has_privileged_user` | `1.0` if `username` matches privileged set (`root`, `admin`, `administrator`, `system`, `sudo`, `sa`) |
| `6` | `rule_weight` | Highest matched deterministic rule weight in `[0.0, 1.0]` |
| `7` | `burst_velocity_norm` | `min(recent_host_events_60m, 20) / 20.0` |

---

## 2. Explicit Model Lifecycle & Honest States (`AnomalyModelManager`)

`AnomalyScoreResult` exposes `score`, `model_version`, `is_provisional`, `model_state`, `training_samples`, `model_load_error`, and `explanation`. Three mutually exclusive runtime states are enforced:

1. **`trained_ml` (`iforest-soc-v1`):**
   - Triggered when `iforest_soc_v1.joblib` and `iforest_soc_v1_meta.json` in `TRAILGUARD_MODEL_DIR` pass validation in `load_model()` (JSON parsing, `joblib.load`, `scaler`/`model` keys, and exact `FEATURE_NAMES` order check).
   - Computes deterministic score `0–100` by blending sigmoid-scaled `IsolationForest.decision_function` deviation (`65%`) with severity/rule signal context (`35%`).
2. **`untrained_provisional` (`provisional-statistical-v1`):**
   - Used ONLY when no valid trained model artifact exists on disk **and** `allow_provisional=True`.
   - Always reports `is_provisional=True` and `training_samples=0` so callers and UIs never mistake the cold-start heuristic for trained ML.
3. **`model_unavailable` (`score=None`):**
   - Returned when `allow_provisional=False` and either no model is trained or an artifact/metadata file is missing or corrupted.
   - `load_model()` catches corrupt JSON, invalid `joblib` binaries, missing keys, and feature mismatches cleanly—storing details in `model_load_error` without crashing inference or falsely claiming `trained_ml`.

---

## 3. Training & Dataset Compatibility

- **`train_from_database(connection, include_synthetic_baseline=True)`:**
  - Extracts validated 8-D feature vectors from SQLite `security_events` (skipping malformed legacy rows cleanly and reporting `skipped_invalid_rows`).
  - Requires `MIN_TRAINING_SAMPLES = 15` real events when `include_synthetic_baseline=False`; otherwise returns `{"trained": False, "model_state": "model_unavailable", ...}`.
  - When `include_synthetic_baseline=True` in dev/demo bootstrap mode, sets `"used_synthetic_bootstrap": True` transparently in metadata and records model metadata in SQLite `ml_models`.
- **External Benchmark Schema Alignment (`REAL_DATASET_SCHEMA_NOTE`):**
  - Ready for normalized ingestion of `CICIDS-2017`, `UNSW-NB15`, and labelled production SOC telemetry mapped to `[event_id, timestamp, host, source_tool, severity, description, source_ip/destination_ip, username]`.

---

## 4. Synthetic Holdout Benchmark Disclosure (`evaluate_on_benchmark()`)

`evaluate_on_benchmark()` returns explicit provenance flags alongside metrics:
- `"evaluation_type": "synthetic_holdout_benchmark"`
- `"is_synthetic_benchmark": True`
- `"production_telemetry_evaluated": False`
- Current deterministic holdout benchmark (`25` synthetic benign / `15` synthetic attack vectors): **`precision=0.8667`**, **`recall=0.8667`**, **`false_positive_rate=0.08`**. These measure pipeline separability on synthetic holdouts only—not real-world SOC generalization.
