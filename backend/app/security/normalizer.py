from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..models import SecurityEvent, WazuhAlertInput

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_PATTERN = re.compile(
    r"\b(?:user(?:name)?|acct|account|for)\s*[=:]?\s*([a-zA-Z0-9._-]{2,48})\b",
    re.IGNORECASE,
)


def extract_valid_ips(text: str) -> list[str]:
    ips: list[str] = []
    for candidate in IPV4_PATTERN.findall(text or ""):
        try:
            ipaddress.ip_address(candidate)
            if candidate not in ips:
                ips.append(candidate)
        except ValueError:
            continue
    return ips


def extract_username(text: str) -> str | None:
    if not text:
        return None
    match = USER_PATTERN.search(text)
    if not match:
        return None
    candidate = match.group(1).strip()
    if candidate.lower() in {"root", "admin", "administrator"} or len(candidate) >= 2:
        if candidate.lower() not in {"uid", "pid", "tty", "ssh", "auth", "failed", "attempt"}:
            return candidate
    return None


def wazuh_level_to_severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


@dataclass
class NormalizedTelemetry:
    event_id: str
    timestamp: datetime
    host: str
    source_tool: str
    event_type: str
    severity: str
    description: str
    raw_reference: str
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    rule_id: str | None = None
    rule_groups: list[str] = field(default_factory=list)
    rule_level: int | None = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    def to_security_event(self) -> SecurityEvent:
        return SecurityEvent(
            event_id=self.event_id,
            timestamp=self.timestamp,
            host=self.host,
            source_tool=self.source_tool,  # type: ignore[arg-type]
            event_type=self.event_type,
            severity=self.severity,  # type: ignore[arg-type]
            description=self.description,
            raw_reference=self.raw_reference,
        )


def normalize_security_event(event: SecurityEvent, extra_meta: dict[str, Any] | None = None) -> NormalizedTelemetry:
    meta = dict(extra_meta or {})
    combined_text = f"{event.event_type} {event.description}"
    ips = extract_valid_ips(combined_text)
    src_ip = str(meta.get("source_ip")).strip() if meta.get("source_ip") else (ips[0] if ips else None)
    dst_ip = str(meta.get("destination_ip")).strip() if meta.get("destination_ip") else (ips[1] if len(ips) > 1 else None)
    username = str(meta.get("username")).strip() if meta.get("username") else extract_username(combined_text)
    rule_id = str(meta.get("rule_id")).strip() if meta.get("rule_id") else None

    return NormalizedTelemetry(
        event_id=event.event_id.strip(),
        timestamp=event.timestamp.astimezone(timezone.utc),
        host=event.host.strip(),
        source_tool=event.source_tool,
        event_type=event.event_type.strip(),
        severity=event.severity,
        description=event.description.strip(),
        raw_reference=event.raw_reference.strip(),
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=username,
        rule_id=rule_id,
        rule_groups=list(meta.get("rule_groups") or []),
        raw_metadata=meta,
    )


def normalize_wazuh_alert(alert: WazuhAlertInput) -> NormalizedTelemetry:
    raw_dict = alert.model_dump(mode="python")
    data_block = raw_dict.get("data") if isinstance(raw_dict.get("data"), dict) else {}
    full_log = str(raw_dict.get("full_log") or "")
    agent_block = raw_dict.get("agent") if isinstance(raw_dict.get("agent"), dict) else {}

    event_id = f"WAZUH-{alert.id}"
    group = next((value.strip() for value in alert.rule.groups if value.strip()), "")
    event_type = group.replace("_", " ").title() if group else f"Wazuh rule {alert.rule.id}"

    combined_text = f"{alert.rule.description} {full_log}"
    ips = extract_valid_ips(combined_text)
    src_ip = (
        str(data_block.get("srcip")).strip()
        if data_block.get("srcip")
        else (str(agent_block.get("ip")).strip() if agent_block.get("ip") else (ips[0] if ips else None))
    )
    dst_ip = (
        str(data_block.get("dstip")).strip()
        if data_block.get("dstip")
        else (ips[1] if len(ips) > 1 else None)
    )
    username = (
        str(data_block.get("srcuser") or data_block.get("dstuser")).strip()
        if (data_block.get("srcuser") or data_block.get("dstuser"))
        else extract_username(combined_text)
    )

    return NormalizedTelemetry(
        event_id=event_id,
        timestamp=alert.timestamp.astimezone(timezone.utc),
        host=alert.agent.name,
        source_tool="Wazuh",
        event_type=event_type,
        severity=wazuh_level_to_severity(alert.rule.level),
        description=alert.rule.description,
        raw_reference=f"wazuh:alert:{alert.id}",
        source_ip=src_ip or None,
        destination_ip=dst_ip or None,
        username=username or None,
        rule_id=str(alert.rule.id),
        rule_groups=list(alert.rule.groups),
        rule_level=alert.rule.level,
        raw_metadata={"agent_id": agent_block.get("id"), "has_full_log": bool(full_log)},
    )


def normalize_generic_source_payload(payload: dict[str, Any]) -> NormalizedTelemetry:
    """Adapter supporting Sysmon/Suricata/JSON telemetry dicts before SecurityEvent validation."""
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object")

    source_raw = str(payload.get("source_tool") or payload.get("source") or "").strip().lower()
    if "suricata" in source_raw or ("alert" in payload and "src_ip" in payload):
        ts_raw = str(payload.get("timestamp") or "").strip()
        if not ts_raw:
            raise ValueError("Suricata payload requires timestamp")
        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError("timestamp must include timezone")
        alert_obj = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
        sev_num = int(alert_obj.get("severity", 2))
        sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
        severity = sev_map.get(sev_num, "medium")
        signature = str(alert_obj.get("signature") or payload.get("event_type") or "Suricata IDS Alert").strip()
        event_id = str(payload.get("event_id") or payload.get("flow_id") or "").strip()
        if not event_id:
            raise ValueError("Suricata payload requires event_id or flow_id")
        return NormalizedTelemetry(
            event_id=event_id if event_id.startswith("SURICATA-") else f"SURICATA-{event_id}",
            timestamp=ts.astimezone(timezone.utc),
            host=str(payload.get("host") or payload.get("dest_ip") or "unknown-sensor").strip(),
            source_tool="Suricata",
            event_type=signature[:200],
            severity=severity,
            description=str(payload.get("description") or signature).strip(),
            raw_reference=str(payload.get("raw_reference") or f"suricata:sig:{alert_obj.get('signature_id', 'unknown')}").strip(),
            source_ip=str(payload.get("src_ip")).strip() if payload.get("src_ip") else None,
            destination_ip=str(payload.get("dest_ip")).strip() if payload.get("dest_ip") else None,
            rule_id=str(alert_obj.get("signature_id")) if alert_obj.get("signature_id") else None,
        )

    event = SecurityEvent(**payload)
    return normalize_security_event(event)
