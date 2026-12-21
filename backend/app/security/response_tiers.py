from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .detection_engine import DetectionResult
from .normalizer import NormalizedTelemetry

TIER1_LOW_IMPACT_ACTIONS = (
    "AUTO_TAG_EVENT",
    "AUTO_RAISE_LOGGING",
    "AUTO_WATCHLIST_HOST",
)

TIER2_HIGH_IMPACT_ACTIONS = (
    "isolate_host",
    "disable_account",
    "block_egress_ip",
)

RULE_TAG_MAP = {
    "RULE-TG-001": "credential-access",
    "RULE-TG-002": "privilege-escalation",
    "RULE-TG-003": "suspicious-execution",
    "RULE-TG-004": "container-escape",
    "RULE-TG-005": "c2-beacon",
    "RULE-TG-006": "credential-dumping",
    "RULE-TG-007": "persistence",
    "RULE-TG-008": "lateral-movement",
    "RULE-TG-009": "removable-media-insert",
    "RULE-TG-010": "removable-media-remove",
    "RULE-TG-011": "sensor-tampering",
    "RULE-TG-012": "restricted-file-capture",
}


@dataclass
class TieredResponsePlan:
    tier1_actions: list[dict[str, Any]] = field(default_factory=list)
    tier2_proposals: list[dict[str, Any]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raise_logging: bool = False
    watchlist_host: bool = False


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def plan_tiered_response(
    telemetry: NormalizedTelemetry,
    detection: DetectionResult,
    prompt_injection_detected: bool = False,
) -> TieredResponsePlan:
    """
    Classify responses into:
      - Tier 1 (low-impact, safe to auto-execute): tagging, raising logging, host watchlist
      - Tier 2 (high-impact, strictly gated behind human approval): host isolation, account disable, IP block
    """
    plan = TieredResponsePlan()
    tags: list[str] = []
    for rule in detection.matched_rules:
        rid = rule.get("rule_id", "")
        mapped = RULE_TAG_MAP.get(rid)
        if mapped and mapped not in tags:
            tags.append(mapped)

    if prompt_injection_detected and "prompt-injection-suspect" not in tags:
        tags.append("prompt-injection-suspect")

    severity = detection.effective_severity
    if not tags and severity in {"high", "critical"}:
        tags.append(f"severity-{severity}")
    plan.tags = tags

    if tags:
        plan.tier1_actions.append(
            {
                "action_type": "AUTO_TAG_EVENT",
                "tier": "TIER_1_AUTO",
                "target": f"event:{telemetry.event_id}",
                "detail": f"Applied tags: {', '.join(tags)}",
                "tags": tags,
            }
        )

    if severity in {"high", "critical"} or prompt_injection_detected:
        plan.raise_logging = True
        plan.tier1_actions.append(
            {
                "action_type": "AUTO_RAISE_LOGGING",
                "tier": "TIER_1_AUTO",
                "target": f"host:{telemetry.host}",
                "detail": (
                    f"Elevated telemetry collection policy to VERBOSE for 60m on {telemetry.host} "
                    f"(reason: severity={severity}"
                    + (", prompt_injection_suspect" if prompt_injection_detected else "")
                    + ")."
                ),
            }
        )

    if severity == "critical" or len(detection.matched_rules) >= 1 and severity == "high" or prompt_injection_detected:
        plan.watchlist_host = True
        plan.tier1_actions.append(
            {
                "action_type": "AUTO_WATCHLIST_HOST",
                "tier": "TIER_1_AUTO",
                "target": f"host:{telemetry.host}",
                "detail": f"Added {telemetry.host} to heightened correlation watchlist.",
            }
        )

    # Tier 2 high-impact actions are NEVER auto-executed; they are only staged for analyst/admin approval.
    matched_ids = {r.get("rule_id", "") for r in detection.matched_rules}
    if severity == "critical" or "RULE-TG-004" in matched_ids or "RULE-TG-006" in matched_ids:
        plan.tier2_proposals.append(
            {
                "action": f"Isolate host {telemetry.host} (pending analyst approval)",
                "target": telemetry.host,
                "source_ref": telemetry.raw_reference,
                "risk": "HIGH",
            }
        )
    if ("RULE-TG-001" in matched_ids or "RULE-TG-006" in matched_ids) and telemetry.username:
        plan.tier2_proposals.append(
            {
                "action": f"Disable/lock account {telemetry.username} on {telemetry.host}",
                "target": telemetry.username,
                "source_ref": telemetry.raw_reference,
                "risk": "HIGH",
            }
        )
    if "RULE-TG-005" in matched_ids and telemetry.destination_ip:
        plan.tier2_proposals.append(
            {
                "action": f"Block outbound egress IP {telemetry.destination_ip}",
                "target": telemetry.destination_ip,
                "source_ref": telemetry.raw_reference,
                "risk": "MEDIUM",
            }
        )

    return plan


def execute_tier1_and_stage_tier2(
    connection: sqlite3.Connection,
    telemetry: NormalizedTelemetry,
    detection: DetectionResult,
    incident_id: str | None = None,
    alert_id: str | None = None,
    prompt_injection_detected: bool = False,
) -> dict[str, Any]:
    """Persist executed Tier 1 automated actions and stage Tier 2 proposals as PENDING."""
    plan = plan_tiered_response(telemetry, detection, prompt_injection_detected=prompt_injection_detected)
    now = _utc_now()
    executed_ids: list[str] = []
    staged_ids: list[str] = []

    for item in plan.tier1_actions:
        aid = f"AUTO-{uuid.uuid4().hex[:10].upper()}"
        connection.execute(
            """
            INSERT INTO auto_response_actions (
                auto_id, event_id, incident_id, alert_id, tier, action_type,
                target, detail, status, executed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'EXECUTED', ?)
            """,
            (
                aid,
                telemetry.event_id,
                incident_id,
                alert_id,
                item["tier"],
                item["action_type"],
                item["target"],
                item["detail"],
                now,
            ),
        )
        executed_ids.append(aid)

    if plan.raise_logging or plan.watchlist_host:
        logging_level = "VERBOSE" if plan.raise_logging else "NORMAL"
        reason = ", ".join(plan.tags) if plan.tags else f"severity={detection.effective_severity}"
        connection.execute(
            """
            INSERT INTO host_watchlists (
                host, logging_level, watch_status, tags_json, reason, updated_at
            ) VALUES (?, ?, 'ACTIVE', ?, ?, ?)
            ON CONFLICT(host) DO UPDATE SET
                logging_level = CASE
                    WHEN excluded.logging_level = 'VERBOSE' THEN 'VERBOSE'
                    ELSE host_watchlists.logging_level
                END,
                watch_status = 'ACTIVE',
                tags_json = excluded.tags_json,
                reason = excluded.reason,
                updated_at = excluded.updated_at
            """,
            (telemetry.host, logging_level, json.dumps(plan.tags), reason, now),
        )

    for proposal in plan.tier2_proposals:
        existing = connection.execute(
            """
            SELECT action_id FROM soar_actions
            WHERE target = ? AND source_ref = ? AND status = 'PENDING'
            LIMIT 1
            """,
            (proposal["target"], proposal["source_ref"]),
        ).fetchone()
        if existing is not None:
            continue
        pid = f"SOAR-{uuid.uuid4().hex[:10].upper()}"
        connection.execute(
            """
            INSERT INTO soar_actions (
                action_id, action, target, source_ref, incident_id, alert_id,
                risk, execution_mode, status, requested_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'dry_run', 'PENDING', 'tier2-gate', ?, ?)
            """,
            (
                pid,
                proposal["action"],
                proposal["target"],
                proposal["source_ref"],
                incident_id,
                alert_id,
                proposal["risk"],
                now,
                now,
            ),
        )
        staged_ids.append(pid)

    return {
        "tags": plan.tags,
        "tier1_executed_count": len(executed_ids),
        "tier1_action_ids": executed_ids,
        "tier2_staged_count": len(staged_ids),
        "tier2_proposal_ids": staged_ids,
        "raise_logging": plan.raise_logging,
        "watchlist_host": plan.watchlist_host,
    }
