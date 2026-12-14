from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from ..ml.anomaly import AnomalyScoreResult
from ..security.detection_engine import BENIGN_TEST_MARKERS, SEVERITY_ORDER, DetectionResult
from ..security.normalizer import NormalizedTelemetry, extract_valid_ips


@dataclass(frozen=True)
class CorrelationConfig:
    window_minutes: int = 60
    forward_skew_minutes: int = 5
    min_correlated_for_escalation: int = 2
    ml_escalate_threshold: int = 82
    max_correlated_ids: int = 15


@dataclass
class CorrelationResult:
    correlated_event_ids: list[str] = field(default_factory=list)
    correlation_reasons: list[str] = field(default_factory=list)
    matched_dimensions: list[str] = field(default_factory=list)
    should_escalate_incident: bool = False
    incident_id: str | None = None


def _coerce_candidate(item: NormalizedTelemetry | Mapping[str, Any]) -> dict[str, Any] | None:
    if isinstance(item, NormalizedTelemetry):
        return {
            "event_id": item.event_id,
            "timestamp": item.timestamp.astimezone(timezone.utc),
            "host": item.host,
            "source_tool": item.source_tool,
            "event_type": item.event_type,
            "severity": item.severity,
            "description": item.description,
            "raw_reference": item.raw_reference,
            "source_ip": item.source_ip,
            "destination_ip": item.destination_ip,
            "username": item.username,
            "rule_id": item.rule_id,
        }
    try:
        raw_ts = item["timestamp"]
        if isinstance(raw_ts, datetime):
            ts = raw_ts.astimezone(timezone.utc) if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)
        else:
            ts = datetime.fromisoformat(str(raw_ts).strip().replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            else:
                ts = ts.astimezone(timezone.utc)
        return {
            "event_id": str(item["event_id"]).strip(),
            "timestamp": ts,
            "host": str(item["host"]).strip(),
            "source_tool": str(item.get("source_tool") or "").strip(),
            "event_type": str(item.get("event_type") or "").strip(),
            "severity": str(item.get("severity") or "low").strip(),
            "description": str(item.get("description") or "").strip(),
            "raw_reference": str(item.get("raw_reference") or "").strip(),
            "source_ip": str(item["source_ip"]).strip() if item.get("source_ip") else None,
            "destination_ip": str(item["destination_ip"]).strip() if item.get("destination_ip") else None,
            "username": str(item["username"]).strip() if item.get("username") else None,
            "rule_id": str(item["rule_id"]).strip() if item.get("rule_id") else None,
        }
    except Exception:
        return None


def correlate_telemetry_batch(
    telemetry: NormalizedTelemetry,
    candidate_events: Iterable[NormalizedTelemetry | Mapping[str, Any]],
    detection: DetectionResult,
    ml_result: AnomalyScoreResult | None = None,
    config: CorrelationConfig | None = None,
) -> CorrelationResult:
    """Group related events across host, source/destination IP, user, rule ID, and repeated alert types."""
    if detection.is_benign_test_event:
        return CorrelationResult()

    cfg = config or CorrelationConfig()
    ts_utc = telemetry.timestamp.astimezone(timezone.utc)
    window_start = ts_utc - timedelta(minutes=cfg.window_minutes)
    window_end = ts_utc + timedelta(minutes=cfg.forward_skew_minutes)

    correlated_ids: list[str] = []
    reasons: list[str] = []
    matched_dimensions: set[str] = set()

    same_host_count = 0
    same_src_ip_count = 0
    same_dst_ip_count = 0
    same_user_count = 0
    same_rule_count = 0
    same_type_count = 0

    telemetry_rule_ids = {
        r["rule_id"].strip().lower()
        for r in detection.matched_rules
        if isinstance(r, dict) and r.get("rule_id")
    }
    if telemetry.rule_id:
        telemetry_rule_ids.add(telemetry.rule_id.strip().lower())

    for raw_item in candidate_events:
        cand = _coerce_candidate(raw_item)
        if not cand:
            continue
        if cand["event_id"] == telemetry.event_id:
            continue
        if not (window_start <= cand["timestamp"] <= window_end):
            continue

        desc_lower = cand["description"].lower()
        if any(marker in desc_lower for marker in BENIGN_TEST_MARKERS):
            continue

        cand_text = f"{cand['description']} {cand['raw_reference']}"
        cand_ips = set(extract_valid_ips(cand_text))
        if cand["source_ip"]:
            cand_ips.add(cand["source_ip"])
        if cand["destination_ip"]:
            cand_ips.add(cand["destination_ip"])

        matched_this_row = False

        if telemetry.host and cand["host"] == telemetry.host:
            same_host_count += 1
            matched_dimensions.add("host")
            matched_this_row = True

        if telemetry.source_ip and (
            cand["source_ip"] == telemetry.source_ip or telemetry.source_ip in cand_ips
        ):
            same_src_ip_count += 1
            matched_dimensions.add("source_ip")
            matched_this_row = True

        if telemetry.destination_ip and (
            cand["destination_ip"] == telemetry.destination_ip or telemetry.destination_ip in cand_ips
        ):
            same_dst_ip_count += 1
            matched_dimensions.add("destination_ip")
            matched_this_row = True

        if telemetry.username and (
            (cand["username"] and cand["username"].lower() == telemetry.username.lower())
            or telemetry.username.lower() in desc_lower
        ):
            same_user_count += 1
            matched_dimensions.add("username")
            matched_this_row = True

        cand_rule = cand["rule_id"].lower() if cand["rule_id"] else ""
        if telemetry_rule_ids and (
            (cand_rule and cand_rule in telemetry_rule_ids)
            or any(rid in cand_text.lower() for rid in telemetry_rule_ids)
        ):
            same_rule_count += 1
            matched_dimensions.add("rule_id")
            matched_this_row = True

        # Only group purely by event_type when this event already carries an alert signal
        # so unrelated benign/low events on separate hosts are not falsely grouped together.
        if (
            cand["event_type"]
            and cand["event_type"] == telemetry.event_type
            and (matched_this_row or detection.should_generate_alert)
        ):
            same_type_count += 1
            matched_dimensions.add("event_type")
            matched_this_row = True

        if matched_this_row and cand["event_id"] not in correlated_ids:
            correlated_ids.append(cand["event_id"])

    if same_host_count > 0:
        reasons.append(
            f"{same_host_count} nearby event(s) observed on host '{telemetry.host}' within {cfg.window_minutes}m"
        )
    if same_src_ip_count > 0 and telemetry.source_ip:
        reasons.append(
            f"{same_src_ip_count} event(s) shared source IP {telemetry.source_ip} within {cfg.window_minutes}m"
        )
    if same_dst_ip_count > 0 and telemetry.destination_ip:
        reasons.append(
            f"{same_dst_ip_count} event(s) shared destination IP {telemetry.destination_ip} within {cfg.window_minutes}m"
        )
    if same_user_count > 0 and telemetry.username:
        reasons.append(
            f"{same_user_count} event(s) referenced identity '{telemetry.username}' within {cfg.window_minutes}m"
        )
    if same_rule_count > 0:
        reasons.append(
            f"{same_rule_count} event(s) matched overlapping rule identifier(s) within {cfg.window_minutes}m"
        )
    if same_type_count > 0:
        reasons.append(
            f"{same_type_count} repeated '{telemetry.event_type}' event(s) within {cfg.window_minutes}m"
        )

    ml_score = int(ml_result.score) if (ml_result is not None and ml_result.score is not None) else 0
    should_escalate = bool(
        (detection.effective_severity == "critical" and detection.matched_rules)
        or (len(correlated_ids) >= cfg.min_correlated_for_escalation and detection.should_generate_alert)
        or (ml_score >= cfg.ml_escalate_threshold and bool(detection.matched_rules))
    )

    return CorrelationResult(
        correlated_event_ids=correlated_ids[: cfg.max_correlated_ids],
        correlation_reasons=reasons,
        matched_dimensions=sorted(matched_dimensions),
        should_escalate_incident=should_escalate,
    )


def correlate_event(
    connection: sqlite3.Connection,
    telemetry: NormalizedTelemetry,
    detection: DetectionResult,
    ml_result: AnomalyScoreResult | None = None,
    config: CorrelationConfig | None = None,
) -> CorrelationResult:
    if detection.is_benign_test_event:
        return CorrelationResult()

    cfg = config or CorrelationConfig()
    ts_utc = telemetry.timestamp.astimezone(timezone.utc)
    window_start = (ts_utc - timedelta(minutes=cfg.window_minutes)).isoformat().replace("+00:00", "Z")
    window_end = (ts_utc + timedelta(minutes=cfg.forward_skew_minutes)).isoformat().replace("+00:00", "Z")

    rows = connection.execute(
        """
        SELECT event_id, timestamp, host, source_tool, event_type, severity, description, raw_reference
        FROM security_events
        WHERE event_id != ? AND timestamp BETWEEN ? AND ?
        ORDER BY timestamp DESC
        LIMIT 250
        """,
        (telemetry.event_id, window_start, window_end),
    ).fetchall()

    candidates = [dict(row) for row in rows]
    return correlate_telemetry_batch(
        telemetry=telemetry,
        candidate_events=candidates,
        detection=detection,
        ml_result=ml_result,
        config=cfg,
    )


def _max_sev(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 1) >= SEVERITY_ORDER.get(b, 1) else b


def link_or_create_correlated_incident(
    connection: sqlite3.Connection,
    telemetry: NormalizedTelemetry,
    detection: DetectionResult,
    ml_result: AnomalyScoreResult | None,
    correlation: CorrelationResult,
    alert_id: str | None,
) -> str | None:
    if not correlation.should_escalate_incident:
        return None

    now_iso = telemetry.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    tactics = [phase["title"] for phase in detection.mitre_phases] or [telemetry.event_type]
    recommendation_text = (
        detection.recommendations[0]
        if detection.recommendations
        else "Review correlated alerts and isolate host only after analyst verification."
    )
    ml_score = int(ml_result.score) if (ml_result is not None and ml_result.score is not None) else 0

    existing = connection.execute(
        """
        SELECT incident_id, severity, tactics_json, anomaly_score
        FROM incidents
        WHERE host = ? AND status IN ('open', 'investigating', 'pending')
        ORDER BY updated_at DESC
        LIMIT 1
        """,
        (telemetry.host,),
    ).fetchone()

    if existing:
        incident_id = existing["incident_id"]
        new_sev = _max_sev(existing["severity"], detection.effective_severity)
        existing_tactics: list[str] = []
        if existing["tactics_json"]:
            try:
                existing_tactics = json.loads(existing["tactics_json"])
            except Exception:
                existing_tactics = []
        for t in tactics:
            if t not in existing_tactics:
                existing_tactics.append(t)
        max_score = max(int(existing["anomaly_score"] or 0), ml_score)

        connection.execute(
            """
            UPDATE incidents
            SET severity = ?, tactics_json = ?, anomaly_score = ?, updated_at = ?,
                recommendation = COALESCE(recommendation, ?)
            WHERE incident_id = ?
            """,
            (
                new_sev,
                json.dumps(existing_tactics),
                max_score,
                now_iso,
                recommendation_text,
                incident_id,
            ),
        )
    else:
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        title = (
            detection.matched_rules[0]["title"]
            if detection.matched_rules
            else telemetry.event_type
        )
        summary_reasons = "; ".join(correlation.correlation_reasons) or detection.rationale
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, title, description, severity, status, host, assignee,
                linked_event_id, linked_alert_id, tactics_json, recommendation,
                investigation_status, anomaly_score, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                f"{title} on {telemetry.host}",
                f"{telemetry.description} Correlation signals: {summary_reasons}",
                detection.effective_severity,
                "open",
                telemetry.host,
                "Unassigned",
                telemetry.event_id,
                alert_id,
                json.dumps(tactics),
                recommendation_text,
                "CORRELATED_TRIAGE",
                ml_score,
                now_iso,
                now_iso,
            ),
        )

    connection.execute(
        """
        INSERT INTO incident_events (incident_id, event_id, alert_id, added_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (incident_id, event_id) DO NOTHING
        """,
        (incident_id, telemetry.event_id, alert_id, now_iso),
    )
    connection.execute(
        """
        INSERT INTO incident_timeline (incident_id, timestamp, title, badge, severity, description)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            now_iso,
            telemetry.event_type,
            telemetry.source_tool,
            detection.effective_severity,
            telemetry.description,
        ),
    )
    correlation.incident_id = incident_id
    return incident_id
