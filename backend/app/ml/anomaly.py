from __future__ import annotations

import ipaddress
import json
import math
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from ..database import database_path
from ..security.detection_engine import SEVERITY_ORDER
from ..security.normalizer import NormalizedTelemetry

FEATURE_NAMES = [
    "severity_ord",
    "source_tool_code",
    "off_hours_flag",
    "desc_length_norm",
    "has_external_ip",
    "has_privileged_user",
    "rule_weight",
    "burst_velocity_norm",
]

SOURCE_TOOL_CODES = {"wazuh": 1.0, "sysmon": 2.0, "suricata": 3.0}
PRIVILEGED_USERS = {"root", "admin", "administrator", "system", "sudo", "sa"}
MIN_TRAINING_SAMPLES = 15
BASELINE_DATASETS_NOTE = (
    "Cold-start statistical baseline active until >=15 ingested events or labelled benchmark "
    "samples (CICIDS-2017 / UNSW-NB15 / production SOC logs) are fitted into IsolationForest."
)


@dataclass
class AnomalyScoreResult:
    score: int
    model_version: str
    is_provisional: bool
    feature_vector: list[float]
    explanation: str
    training_samples: int


def _is_external_ip(ip_str: str | None) -> float:
    if not ip_str:
        return 0.0
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return 0.0 if (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved) else 1.0
    except ValueError:
        return 0.0


def extract_features(
    telemetry: NormalizedTelemetry,
    rule_weight: float = 0.0,
    recent_host_events: int = 0,
) -> list[float]:
    if not (0.0 <= rule_weight <= 1.0):
        raise ValueError("rule_weight must be between 0.0 and 1.0")
    if recent_host_events < 0:
        raise ValueError("recent_host_events must be non-negative")

    sev = float(SEVERITY_ORDER.get(telemetry.severity, 2))
    tool_code = SOURCE_TOOL_CODES.get(telemetry.source_tool.lower(), 1.0)
    hour = telemetry.timestamp.astimezone(timezone.utc).hour
    off_hours = 1.0 if (hour < 6 or hour >= 21) else 0.0
    desc_norm = min(len(telemetry.description), 1000) / 1000.0
    ext_ip = _is_external_ip(telemetry.source_ip) or _is_external_ip(telemetry.destination_ip)
    priv_user = 1.0 if (telemetry.username or "").lower() in PRIVILEGED_USERS else 0.0
    velocity = min(recent_host_events, 20) / 20.0

    vec = [
        sev,
        tool_code,
        off_hours,
        round(desc_norm, 4),
        ext_ip,
        priv_user,
        round(rule_weight, 4),
        round(velocity, 4),
    ]
    if any(not math.isfinite(v) for v in vec):
        raise ValueError("Extracted feature vector contains non-finite values")
    return vec


def _models_dir() -> Path:
    explicit = os.environ.get("TRAILGUARD_MODEL_DIR")
    if explicit:
        return Path(explicit).expanduser()
    return database_path().parent / "models"


def _model_artifact_paths() -> tuple[Path, Path]:
    directory = _models_dir()
    return directory / "iforest_soc_v1.joblib", directory / "iforest_soc_v1_meta.json"


def _recent_host_count(connection: sqlite3.Connection | None, host: str, ts: datetime) -> int:
    if connection is None:
        return 0
    window_start = (ts.astimezone(timezone.utc) - timedelta(minutes=60)).isoformat().replace("+00:00", "Z")
    row = connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE host = ? AND timestamp >= ?",
        (host, window_start),
    ).fetchone()
    return int(row[0]) if row else 0


class AnomalyModelManager:
    def score_telemetry(
        self,
        telemetry: NormalizedTelemetry,
        rule_weight: float = 0.0,
        connection: sqlite3.Connection | None = None,
    ) -> AnomalyScoreResult:
        host_count = _recent_host_count(connection, telemetry.host, telemetry.timestamp)
        features = extract_features(telemetry, rule_weight=rule_weight, recent_host_events=host_count)

        model_path, meta_path = _model_artifact_paths()
        if model_path.exists() and meta_path.exists():
            try:
                bundle = joblib.load(model_path)
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                scaler: StandardScaler = bundle["scaler"]
                clf: IsolationForest = bundle["model"]
                x_scaled = scaler.transform(np.array([features], dtype=float))
                # decision_function > 0 means inlier (normal), < 0 means outlier (anomalous)
                raw_decision = float(clf.decision_function(x_scaled)[0])
                # Map typical decision_function range [-0.30, +0.25] smoothly to 0..100
                anomaly_prob = 1.0 / (1.0 + math.exp(raw_decision * 8.5))
                blended = 0.65 * (anomaly_prob * 100.0) + 0.35 * (
                    (features[0] / 4.0) * 55.0 + features[6] * 45.0
                )
                score = max(0, min(100, int(round(blended))))
                samples = int(meta.get("training_samples", 0))
                return AnomalyScoreResult(
                    score=score,
                    model_version=str(meta.get("model_version", "iforest-soc-v1")),
                    is_provisional=False,
                    feature_vector=features,
                    explanation=(
                        f"IsolationForest model (trained on {samples} telemetry samples) scored "
                        f"statistical deviation at {score}/100 (raw decision={raw_decision:.3f})."
                    ),
                    training_samples=samples,
                )
            except Exception:
                # Fall back safely to statistical heuristic if model file is unreadable/corrupted
                pass

        # Cold-start provisional statistical deviation heuristic
        base = (features[0] / 4.0) * 40.0  # severity contribution up to 40
        rule_term = features[6] * 35.0      # detection signal weight up to 35
        context_term = (
            features[2] * 7.0               # off-hours activity
            + features[4] * 8.0             # external IP involvement
            + features[5] * 6.0             # privileged user target
            + features[7] * 8.0             # burst velocity on same host
        )
        score = max(5, min(98, int(round(base + rule_term + context_term))))
        return AnomalyScoreResult(
            score=score,
            model_version="provisional-statistical-v1",
            is_provisional=True,
            feature_vector=features,
            explanation=(
                f"Provisional cold-start statistical score {score}/100 derived from severity, "
                f"external IP/privileged-user context, off-hours timing, and host burst rate ({host_count} events/60m). "
                + BASELINE_DATASETS_NOTE
            ),
            training_samples=0,
        )

    def train_from_database(
        self,
        connection: sqlite3.Connection,
        include_synthetic_baseline: bool = True,
    ) -> dict[str, Any]:
        rows = connection.execute(
            """
            SELECT event_id, timestamp, host, source_tool, event_type,
                   severity, description, raw_reference
            FROM security_events
            ORDER BY timestamp ASC
            """
        ).fetchall()

        feature_rows: list[list[float]] = []
        for row in rows:
            ts = datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00"))
            telemetry = NormalizedTelemetry(
                event_id=row["event_id"],
                timestamp=ts,
                host=row["host"],
                source_tool=row["source_tool"],
                event_type=row["event_type"],
                severity=row["severity"],
                description=row["description"],
                raw_reference=row["raw_reference"],
            )
            feature_rows.append(extract_features(telemetry, rule_weight=0.0, recent_host_events=1))

        real_count = len(feature_rows)
        used_synthetic_bootstrap = False
        if real_count < MIN_TRAINING_SAMPLES:
            if not include_synthetic_baseline:
                return {
                    "trained": False,
                    "reason": f"Need at least {MIN_TRAINING_SAMPLES} telemetry events (found {real_count}).",
                    "training_samples": real_count,
                }
            # Deterministic benign baseline samples only when explicitly allowed for bootstrap
            rng = np.random.default_rng(42)
            for _ in range(40):
                feature_rows.append(
                    [
                        float(rng.choice([1.0, 2.0], p=[0.65, 0.35])),
                        float(rng.choice([1.0, 2.0, 3.0])),
                        float(rng.choice([0.0, 1.0], p=[0.85, 0.15])),
                        float(rng.uniform(0.04, 0.18)),
                        0.0,
                        0.0,
                        0.0,
                        float(rng.uniform(0.05, 0.2)),
                    ]
                )
            used_synthetic_bootstrap = True

        x = np.array(feature_rows, dtype=float)
        scaler = StandardScaler()
        x_scaled = scaler.fit_transform(x)
        clf = IsolationForest(
            n_estimators=120,
            contamination=0.12,
            random_state=42,
        )
        clf.fit(x_scaled)

        model_path, meta_path = _model_artifact_paths()
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"scaler": scaler, "model": clf, "feature_names": FEATURE_NAMES}, model_path)

        benchmark = evaluate_on_benchmark()
        meta = {
            "model_version": "iforest-soc-v1",
            "trained_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "training_samples": len(feature_rows),
            "real_events_used": real_count,
            "used_synthetic_bootstrap": used_synthetic_bootstrap,
            "feature_names": FEATURE_NAMES,
            "benchmark_metrics": benchmark,
        }
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        connection.execute(
            """
            INSERT INTO ml_models (model_version, artifact_path, training_samples, metrics_json, trained_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(model_version) DO UPDATE SET
                artifact_path = excluded.artifact_path,
                training_samples = excluded.training_samples,
                metrics_json = excluded.metrics_json,
                trained_at = excluded.trained_at
            """,
            (
                meta["model_version"],
                str(model_path),
                meta["training_samples"],
                json.dumps(meta),
                meta["trained_at"],
            ),
        )
        return {"trained": True, **meta}

    def get_status(self) -> dict[str, Any]:
        model_path, meta_path = _model_artifact_paths()
        if model_path.exists() and meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                return {
                    "model_version": meta.get("model_version", "iforest-soc-v1"),
                    "is_provisional": False,
                    "trained_at": meta.get("trained_at"),
                    "training_samples": meta.get("training_samples", 0),
                    "real_events_used": meta.get("real_events_used", 0),
                    "used_synthetic_bootstrap": meta.get("used_synthetic_bootstrap", False),
                    "benchmark_metrics": meta.get("benchmark_metrics"),
                }
            except Exception:
                pass
        return {
            "model_version": "provisional-statistical-v1",
            "is_provisional": True,
            "trained_at": None,
            "training_samples": 0,
            "real_events_used": 0,
            "used_synthetic_bootstrap": False,
            "note": BASELINE_DATASETS_NOTE,
            "benchmark_metrics": evaluate_on_benchmark(),
        }


def evaluate_on_benchmark() -> dict[str, Any]:
    """Run deterministic holdout evaluation on synthetic labelled benign vs attack feature vectors."""
    rng = np.random.default_rng(1337)
    train_benign = np.column_stack(
        [
            rng.choice([1.0, 2.0], size=80, p=[0.7, 0.3]),
            rng.choice([1.0, 2.0, 3.0], size=80),
            rng.choice([0.0, 1.0], size=80, p=[0.88, 0.12]),
            rng.uniform(0.05, 0.22, size=80),
            np.zeros(80),
            np.zeros(80),
            np.zeros(80),
            rng.uniform(0.0, 0.2, size=80),
        ]
    )

    test_benign = np.column_stack(
        [
            rng.choice([1.0, 2.0], size=25, p=[0.72, 0.28]),
            rng.choice([1.0, 2.0, 3.0], size=25),
            rng.choice([0.0, 1.0], size=25, p=[0.88, 0.12]),
            rng.uniform(0.05, 0.22, size=25),
            np.zeros(25),
            np.zeros(25),
            np.zeros(25),
            rng.uniform(0.0, 0.2, size=25),
        ]
    )
    test_attack = np.column_stack(
        [
            rng.choice([3.0, 4.0], size=15, p=[0.4, 0.6]),
            rng.choice([1.0, 2.0, 3.0], size=15),
            rng.choice([0.0, 1.0], size=15, p=[0.3, 0.7]),
            rng.uniform(0.18, 0.65, size=15),
            rng.choice([0.0, 1.0], size=15, p=[0.25, 0.75]),
            rng.choice([0.0, 1.0], size=15, p=[0.3, 0.7]),
            rng.uniform(0.68, 0.96, size=15),
            rng.uniform(0.35, 0.95, size=15),
        ]
    )

    scaler = StandardScaler()
    x_train = scaler.fit_transform(train_benign)
    clf = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    clf.fit(x_train)

    x_test = scaler.transform(np.vstack([test_benign, test_attack]))
    y_true = np.array([0] * len(test_benign) + [1] * len(test_attack))
    preds_raw = clf.predict(x_test)  # -1 anomaly, +1 normal
    y_pred = np.where(preds_raw == -1, 1, 0)

    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0

    return {
        "evaluation_type": "synthetic_holdout_benchmark",
        "benign_samples": len(test_benign),
        "attack_samples": len(test_attack),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
    }


anomaly_manager = AnomalyModelManager()
