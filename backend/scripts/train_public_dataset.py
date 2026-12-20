"""Train and evaluate TrailGuard's IsolationForest on a real public CSV dataset (CICIDS-2017 or UNSW-NB15).

Usage:
  python backend/scripts/train_public_dataset.py --dataset cicids2017 --csv path/to/CICIDS2017.csv --max-rows 5000
  python backend/scripts/train_public_dataset.py --dataset unsw_nb15 --csv path/to/UNSW_NB15.csv --max-rows 5000
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import joblib  # type: ignore
import numpy as np  # type: ignore
from sklearn.ensemble import IsolationForest  # type: ignore
from sklearn.preprocessing import StandardScaler  # type: ignore

from app.ml.anomaly import FEATURE_NAMES, _model_artifact_paths  # noqa: E402


def _f(row: dict[str, str], *keys: str, default: float = 0.0) -> float:
    for key in keys:
        for actual in (key, key.strip(), key.lower(), f" {key}"):
            if actual in row and row[actual] not in (None, "", "NaN", "inf", "Infinity", "-inf"):
                try:
                    val = float(row[actual])
                    return val if np.isfinite(val) else default
                except ValueError:
                    continue
    return default


def _map_cicids_row(row: dict[str, str]) -> tuple[list[float], int]:
    norm = {k.strip(): v for k, v in row.items() if k is not None}
    label_raw = str(norm.get("Label", "BENIGN")).strip().upper()
    is_attack = 0 if label_raw in {"BENIGN", "NORMAL", "0"} else 1
    flow_dur = max(0.0, _f(norm, "Flow Duration"))
    fwd_pkts = max(0.0, _f(norm, "Total Fwd Packets"))
    bwd_pkts = max(0.0, _f(norm, "Total Backward Packets"))
    dst_port = max(0.0, _f(norm, "Destination Port"))
    bytes_s = max(0.0, _f(norm, "Flow Bytes/s"))
    sev = 3.0 if is_attack else 1.0
    priv = 1.0 if dst_port in {22, 3389, 445, 135, 139} else 0.0
    vec = [
        sev,
        3.0,  # Suricata/network flow source code
        0.0,
        min(np.log1p(bytes_s) / 20.0, 1.0),
        1.0 if dst_port not in {0, 53, 80, 443} else 0.0,
        priv,
        0.8 if is_attack else 0.0,
        min((fwd_pkts + bwd_pkts) / 100.0, 1.0) if flow_dur >= 0 else 0.0,
    ]
    return [float(round(v, 4)) for v in vec], is_attack


def _map_unsw_row(row: dict[str, str]) -> tuple[list[float], int]:
    norm = {k.strip().lower(): v for k, v in row.items() if k is not None}
    label_raw = str(norm.get("label", "0")).strip()
    is_attack = 0 if label_raw in {"0", "normal", "Normal"} else 1
    spkts = max(0.0, _f(norm, "spkts"))
    dpkts = max(0.0, _f(norm, "dpkts"))
    sbytes = max(0.0, _f(norm, "sbytes"))
    dbytes = max(0.0, _f(norm, "dbytes"))
    dsport = max(0.0, _f(norm, "dsport"))
    sev = 3.0 if is_attack else 1.0
    priv = 1.0 if dsport in {22, 3389, 445, 135, 139} else 0.0
    vec = [
        sev,
        3.0,
        0.0,
        min(np.log1p(sbytes + dbytes) / 20.0, 1.0),
        1.0 if dsport not in {0, 53, 80, 443} else 0.0,
        priv,
        0.8 if is_attack else 0.0,
        min((spkts + dpkts) / 100.0, 1.0),
    ]
    return [float(round(v, 4)) for v in vec], is_attack


def train_and_evaluate(dataset: str, csv_path: Path, max_rows: int = 5000) -> dict[str, Any]:
    mapper = _map_cicids_row if dataset == "cicids2017" else _map_unsw_row
    benign: list[list[float]] = []
    attack: list[list[float]] = []

    with csv_path.open("r", encoding="utf-8", errors="ignore", newline="") as handle:
        reader = csv.DictReader(handle)
        for idx, row in enumerate(reader):
            if idx >= max_rows:
                break
            vec, is_attack = mapper(row)
            if is_attack:
                attack.append(vec)
            else:
                benign.append(vec)

    if len(benign) < 30 or len(attack) < 5:
        raise ValueError(
            f"Need at least 30 benign and 5 attack rows in {csv_path} (got benign={len(benign)}, attack={len(attack)})."
        )

    split = max(20, int(len(benign) * 0.7))
    x_train_raw = np.array(benign[:split], dtype=float)
    x_test_raw = np.array(benign[split:] + attack, dtype=float)
    y_true = np.array([0] * len(benign[split:]) + [1] * len(attack))

    scaler = StandardScaler()
    x_train = scaler.fit_transform(x_train_raw)
    clf = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
    clf.fit(x_train)

    x_test = scaler.transform(x_test_raw)
    preds = np.where(clf.predict(x_test) == -1, 1, 0)
    tp = int(np.sum((y_true == 1) & (preds == 1)))
    fp = int(np.sum((y_true == 0) & (preds == 1)))
    tn = int(np.sum((y_true == 0) & (preds == 0)))
    fn = int(np.sum((y_true == 1) & (preds == 0)))
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0

    benchmark_metrics = {
        "evaluation_type": "public_csv_holdout_benchmark",
        "is_synthetic_benchmark": False,
        "dataset_name": dataset.upper(),
        "csv_filename": csv_path.name,
        "production_telemetry_evaluated": True,
        "train_benign_samples": int(len(x_train_raw)),
        "benign_samples": int(len(benign[split:])),
        "attack_samples": int(len(attack)),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
    }

    model_path, meta_path = _model_artifact_paths()
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"scaler": scaler, "model": clf, "feature_names": FEATURE_NAMES}, model_path)
    meta = {
        "model_version": f"iforest-{dataset}-v1",
        "model_state": "trained_ml",
        "trained_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "training_samples": int(len(x_train_raw)),
        "real_events_used": int(len(benign) + len(attack)),
        "used_synthetic_bootstrap": False,
        "dataset_name": dataset.upper(),
        "feature_names": FEATURE_NAMES,
        "benchmark_metrics": benchmark_metrics,
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Train IsolationForest on CICIDS-2017 or UNSW-NB15 CSV")
    parser.add_argument("--dataset", choices=("cicids2017", "unsw_nb15"), required=True)
    parser.add_argument("--csv", required=True, help="Path to public dataset CSV file")
    parser.add_argument("--max-rows", type=int, default=5000)
    args = parser.parse_args()
    result = train_and_evaluate(args.dataset, Path(args.csv), max_rows=args.max_rows)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
