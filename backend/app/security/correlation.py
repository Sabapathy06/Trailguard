from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import timedelta, timezone

from ..ml.anomaly import AnomalyScoreResult
from ..security.detection_engine import SEVERITY_ORDER, DetectionResult
from ..security.normalizer import NormalizedTelemetry


@dataclass
class CorrelationResult:
    correlated_event_ids: list[str] = field(default_factory=list)
    correlation_reasons: list[str] = field(default_factory=list)
    should_escalate_incident: bool = False
    incident_id: str | None = None


def correlate_event(
    connection: sqlite3.Connection,
    telemetry: NormalizedTelemetry,
    detection: DetectionResult,
    ml_result: AnomalyScoreResult,
) -> CorrelationResult:
    if detection.is_benign_test_event:
        return CorrelationResult()

    ts_utc = telemetry.timestamp.astimezone(timezone.utc)
    window_start = (ts_utc - timedelta(minutes=60)).isoformat().replace("+00:00", "Z")
    window_end = (ts_utc + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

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

    correlated_ids: list[str] = []
    reasons: list[str] = []
    same_host_count = 0
    same_ip_count = 0
    same_user_count = 0
    same_type_count = 0

    for row in rows:
        if "no security activity was performed" in str(row["description"]).lower():
            continue
        matched_this_row = False
        if row["host"] == telemetry.host:
            same_host_count += 1
            matched_this_row = True
        if telemetry.source_ip and telemetry.source_ip in f"{row['description']} {row['raw_reference']}":
            same_ip_count += 1
            matched_this_row = True
        if telemetry.username and telemetry.username.lower() in str(row["description"]).lower():
            same_user_count += 1
            matched_this_row = True
        if row["event_type"] == telemetry.event_type:
            same_type_count += 1
            matched_this_row = True

        if matched_this_row and row["event_id"] not in correlated_ids:
            correlated_ids.append(row["event_id"])

    if same_host_count > 0:
        reasons.append(f"{same_host_count} prior event(s) on host '{telemetry.host}' within 60m")
    if same_ip_count > 0 and telemetry.source_ip:
        reasons.append(f"{same_ip_count} event(s) involving source IP {telemetry.source_ip} within 60m")
    if same_user_count > 0 and telemetry.username:
        reasons.append(f"{same_user_count} event(s) targeting user '{telemetry.username}' within 60m")
    if same_type_count > 0:
        reasons.append(f"{same_type_count} repeated '{telemetry.event_type}' event(s) within 60m")

    should_escalate = bool(
        (detection.effective_severity == "critical" and detection.matched_rules)
        or (len(correlated_ids) >= 2 and detection.should_generate_alert)
        or (ml_result.score >= 82 and bool(detection.matched_rules))
    )

    return CorrelationResult(
        correlated_event_ids=correlated_ids[:15],
        correlation_reasons=reasons,
        should_escalate_incident=should_escalate,
    )


def _max_sev(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 1) >= SEVERITY_ORDER.get(b, 1) else b


def link_or_create_correlated_incident(
    connection: sqlite3.Connection,
    telemetry: NormalizedTelemetry,
    detection: DetectionResult,
    ml_result: AnomalyScoreResult,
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
        max_score = max(int(existing["anomaly_score"] or 0), ml_result.score)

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
                f"{telemetry.description} Correlation: {summary_reasons}",
                detection.effective_severity,
                "open",
                telemetry.host,
                "Unassigned",
                telemetry.event_id,
                alert_id,
                json.dumps(tactics),
                recommendation_text,
                "CORRELATED_TRIAGE",
                ml_result.score,
                now_iso,
                now_iso,
            ),
        )

    connection.execute(
        """
        INSERT OR IGNORE INTO incident_events (incident_id, event_id, alert_id, added_at)
        VALUES (?, ?, ?, ?)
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
