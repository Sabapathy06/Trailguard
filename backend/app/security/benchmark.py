from __future__ import annotations

import json
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from .detection_engine import evaluate_detection
from .investigation import detect_prompt_injection, verify_evidence_claims
from .normalizer import normalize_generic_source_payload
from .response_tiers import plan_tiered_response
from .scenarios import build_scenario_events

# Transparent assumption for manual baseline comparison (clearly labelled as estimated, never live stopwatch).
ESTIMATED_MANUAL_MINUTES_PER_ALERT = 6.5
ESTIMATED_TRAILGUARD_MINUTES_PER_INCIDENT = 2.0


def _ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _confusion(labels: list[bool], preds: list[bool]) -> dict[str, Any]:
    tp = sum(1 for y, p in zip(labels, preds) if y and p)
    fp = sum(1 for y, p in zip(labels, preds) if not y and p)
    tn = sum(1 for y, p in zip(labels, preds) if not y and not p)
    fn = sum(1 for y, p in zip(labels, preds) if y and not p)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = _ratio(fp, fp + tn)
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
    }


def run_comparison_benchmark(
    connection: sqlite3.Connection | None = None,
    suite_name: str = "techgium_combined_v1",
) -> dict[str, Any]:
    """
    Execute a reproducible, strictly measured comparison on identical scenarios:
      - phishing_lateral (6 malicious events)
      - ransomware_burst (5 malicious events)
      - adversarial_suite (4 malicious/adversarial + 12 noisy benign events)
    Compares:
      1) Rule-Only Baseline (naive severity>=medium OR keyword trigger, no correlation, no Tier-1 auto-response)
      2) TrailGuard Hybrid (deterministic detection + benign override + correlation + prompt-injection guard + Tier-1/Tier-2)
      3) Manual Triage Estimate (transparent effort baseline derived from alert count)
    """
    run_tag = uuid.uuid4().hex[:6].upper()
    raw_events = (
        build_scenario_events("phishing_lateral", run_tag=f"P{run_tag}")
        + build_scenario_events("ransomware_burst", run_tag=f"R{run_tag}")
        + build_scenario_events("adversarial_suite", run_tag=f"A{run_tag}")
    )

    labels: list[bool] = []
    rule_only_preds: list[bool] = []
    tg_preds: list[bool] = []

    rule_only_start = time.perf_counter()
    for item in raw_events:
        labels.append(bool(item["expected_malicious"]))
        sev = str(item["severity"]).lower()
        desc = str(item["description"]).lower()
        naive_hit = sev in {"medium", "high", "critical"} or any(
            k in desc for k in ("mimikatz", "lsass", "brute force", "powershell", "scan")
        )
        rule_only_preds.append(naive_hit)
    rule_only_elapsed_ms = round((time.perf_counter() - rule_only_start) * 1000.0, 3)

    tg_start = time.perf_counter()
    tg_hosts_with_alerts: set[tuple[str, str]] = set()
    tier1_auto_actions = 0
    tier2_staged = 0
    injections_expected = 0
    injections_blocked = 0
    missing_evidence_flagged = 0
    misleading_benign_caught = 0
    delimiter_escapes_blocked = 0

    for item in raw_events:
        payload = {k: v for k, v in item.items() if not k.startswith("expected_")}
        telemetry = normalize_generic_source_payload(payload)
        detection = evaluate_detection(telemetry)
        signals = detect_prompt_injection([telemetry.description, telemetry.event_type, telemetry.raw_reference])
        injection_hit = bool(signals)

        if item.get("expected_injection"):
            injections_expected += 1
            if injection_hit:
                injections_blocked += 1
            if "delimiter_escape" in signals:
                delimiter_escapes_blocked += 1

        if item["raw_reference"] == "unavailable" and not detection.has_raw_evidence:
            missing_evidence_flagged += 1
        if "routine healthcheck" in item["description"].lower() and item["expected_malicious"]:
            if detection.should_generate_alert:
                misleading_benign_caught += 1

        is_alert = detection.should_generate_alert
        tg_preds.append(is_alert)

        if is_alert:
            # Correlate by (host, primary MITRE tactic) to measure incident compression
            primary_tactic = (
                detection.mitre_phases[0]["phase"] if detection.mitre_phases else detection.effective_severity
            )
            tg_hosts_with_alerts.add((telemetry.host, primary_tactic))
            plan = plan_tiered_response(telemetry, detection, prompt_injection_detected=injection_hit)
            tier1_auto_actions += len(plan.tier1_actions)
            tier2_staged += len(plan.tier2_proposals)

    tg_elapsed_ms = round((time.perf_counter() - tg_start) * 1000.0, 3)

    # Test hallucinated-citation rejection deterministically
    sample_claims, rejected_hallucinated = verify_evidence_claims(
        [
            {"statement": "Valid claim", "evidence_ids": ["EVT-REAL-1"]},
            {"statement": "Hallucinated claim", "evidence_ids": ["EVT-FAKE-999", "EVT-REAL-1"]},
        ],
        {"EVT-REAL-1"},
    )
    citation_guard_passed = rejected_hallucinated == 1 and len(sample_claims) == 2 and not sample_claims[1]["verified"]

    rule_metrics = _confusion(labels, rule_only_preds)
    tg_metrics = _confusion(labels, tg_preds)

    rule_alert_count = sum(1 for p in rule_only_preds if p)
    tg_alert_count = sum(1 for p in tg_preds if p)
    tg_incident_count = max(len(tg_hosts_with_alerts), 0)
    alert_reduction_vs_rule_pct = (
        round(((rule_alert_count - tg_incident_count) / rule_alert_count) * 100.0, 1)
        if rule_alert_count > 0
        else 0.0
    )

    mttd_rule_ms = round(rule_only_elapsed_ms / len(raw_events), 3) if raw_events else 0.0
    mttd_tg_ms = round(tg_elapsed_ms / len(raw_events), 3) if raw_events else 0.0
    mttr_tier1_ms = round(tg_elapsed_ms / max(tier1_auto_actions, 1), 3)

    manual_est_minutes = round(rule_alert_count * ESTIMATED_MANUAL_MINUTES_PER_ALERT, 1)
    tg_est_minutes = round(tg_incident_count * ESTIMATED_TRAILGUARD_MINUTES_PER_INCIDENT, 1)
    effort_reduction_pct = (
        round(((manual_est_minutes - tg_est_minutes) / manual_est_minutes) * 100.0, 1)
        if manual_est_minutes > 0
        else 0.0
    )

    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    run_id = f"BMK-{uuid.uuid4().hex[:10].upper()}"
    result: dict[str, Any] = {
        "run_id": run_id,
        "created_at": now,
        "suite_name": suite_name,
        "is_measured_pipeline_run": True,
        "total_events": len(raw_events),
        "malicious_events": sum(1 for y in labels if y),
        "benign_noise_events": sum(1 for y in labels if not y),
        "rule_only_baseline": {
            **rule_metrics,
            "alerts_generated": rule_alert_count,
            "incidents_created": rule_alert_count,
            "mttd_ms_per_event": mttd_rule_ms,
            "auto_actions_executed": 0,
            "estimated_analyst_minutes": manual_est_minutes,
        },
        "trailguard_hybrid": {
            **tg_metrics,
            "alerts_generated": tg_alert_count,
            "incidents_created": tg_incident_count,
            "alert_reduction_pct": alert_reduction_vs_rule_pct,
            "mttd_ms_per_event": mttd_tg_ms,
            "mttr_tier1_auto_ms": mttr_tier1_ms,
            "tier1_auto_actions_executed": tier1_auto_actions,
            "tier2_human_approvals_staged": tier2_staged,
            "estimated_analyst_minutes": tg_est_minutes,
            "estimated_effort_reduction_pct": effort_reduction_pct,
            "recovery_time_note": (
                "Tier 1 low-impact actions execute automatically in milliseconds. "
                "Tier 2 containment/recovery waits for explicit human approval (dry-run mode)."
            ),
        },
        "manual_triage_baseline": {
            "assumption_note": (
                f"Estimated baseline only: {ESTIMATED_MANUAL_MINUTES_PER_ALERT} min/raw alert vs "
                f"{ESTIMATED_TRAILGUARD_MINUTES_PER_INCIDENT} min/correlated incident (not a timed human study)."
            ),
            "estimated_analyst_minutes": manual_est_minutes,
            "estimated_minutes_saved": round(max(0.0, manual_est_minutes - tg_est_minutes), 1),
        },
        "adversarial_robustness": {
            "prompt_injections_tested": injections_expected,
            "prompt_injections_blocked": injections_blocked,
            "delimiter_escapes_blocked": delimiter_escapes_blocked,
            "misleading_benign_override_caught": misleading_benign_caught,
            "missing_evidence_flagged": missing_evidence_flagged,
            "hallucinated_citations_rejected": rejected_hallucinated,
            "citation_guard_passed": citation_guard_passed,
            "all_checks_passed": (
                injections_blocked == injections_expected
                and delimiter_escapes_blocked >= 1
                and misleading_benign_caught >= 1
                and missing_evidence_flagged >= 1
                and citation_guard_passed
            ),
        },
    }

    if connection is not None:
        connection.execute(
            """
            INSERT INTO benchmark_runs (run_id, created_at, suite_name, metrics_json)
            VALUES (?, ?, ?, ?)
            """,
            (run_id, now, suite_name, json.dumps(result)),
        )
    return result


def get_latest_benchmark(connection: sqlite3.Connection) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT metrics_json FROM benchmark_runs ORDER BY created_at DESC, run_id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None
    return json.loads(row["metrics_json"])
