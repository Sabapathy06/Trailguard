from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..models import SecurityEvent, WazuhAlertInput

_RAW_TOKEN_SPLIT = re.compile(r"[\s,;()<>\"']+")
USER_PATTERN = re.compile(
    r"\b(?:user(?:name)?|acct|account|srcuser|dstuser|for)(?:\s*[=:]\s*|\s+)([a-zA-Z0-9._\\-]{2,64})\b",
    re.IGNORECASE,
)
HASH_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")

_DISALLOWED_USER_TOKENS = {
    "uid",
    "pid",
    "tty",
    "ssh",
    "auth",
    "failed",
    "attempt",
    "user",
    "unknown",
    "invalid",
    "host",
    "service",
    "login",
    "the",
    "all",
    "this",
    "that",
    "an",
    "a",
}


class NormalizationError(ValueError):
    """Raised when incoming security telemetry cannot be safely normalized without guessing fields."""


def _clean_ip_candidate(token: str) -> str | None:
    cleaned = token.strip()
    if not cleaned:
        return None
    if cleaned.startswith("[") and "]" in cleaned:
        # e.g. [2001:db8::1]:443 or [::1]
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1 and "." in cleaned:
        # IPv4 with port, e.g. 192.0.2.10:8080
        host_part, port_part = cleaned.split(":", 1)
        if port_part.isdigit():
            cleaned = host_part
    # Strip IPv6 zone index if present (e.g. fe80::1%eth0)
    if "%" in cleaned and ":" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(cleaned)
        return str(parsed)
    except ValueError:
        return None


def extract_valid_ips(text: str) -> list[str]:
    """Extract validated IPv4 and IPv6 addresses without false-matching timestamps or hostnames."""
    ips: list[str] = []
    if not text:
        return ips
    for raw_token in _RAW_TOKEN_SPLIT.split(text):
        token = raw_token.strip().rstrip(".")
        if not token:
            continue
        # Handle key=value fragments like src_ip=203.0.113.5 or dst=[2001:db8::1]
        if "=" in token:
            token = token.split("=", 1)[1].strip()
        ip_str = _clean_ip_candidate(token)
        if ip_str and ip_str not in ips:
            ips.append(ip_str)
    return ips


def extract_username(text: str) -> str | None:
    if not text:
        return None
    for match in USER_PATTERN.finditer(text):
        candidate = match.group(1).strip()
        if candidate.lower() not in _DISALLOWED_USER_TOKENS:
            return candidate
    return None


_COMPACT_TZ_PATTERN = re.compile(r"([+-]\d{2})(\d{2})$")


def _parse_iso_utc(raw_value: Any, *, field_name: str = "timestamp", allow_naive_utc: bool = False) -> datetime:
    if isinstance(raw_value, datetime):
        dt = raw_value
    elif isinstance(raw_value, str):
        text = raw_value.strip()
        if not text:
            raise NormalizationError(f"{field_name} must not be blank")
        normalized_text = text.replace("Z", "+00:00")
        # Convert compact offsets used by Suricata eve.json (e.g. +0000 -> +00:00)
        normalized_text = _COMPACT_TZ_PATTERN.sub(r"\1:\2", normalized_text)
        try:
            dt = datetime.fromisoformat(normalized_text)
        except ValueError:
            if allow_naive_utc:
                for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
                    try:
                        dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
                        return dt
                    except ValueError:
                        continue
            raise NormalizationError(f"{field_name} is not a valid ISO-8601 timestamp")
    else:
        raise NormalizationError(f"{field_name} must be an ISO-8601 timestamp string or datetime")

    if dt.tzinfo is None or dt.utcoffset() is None:
        if allow_naive_utc:
            return dt.replace(tzinfo=timezone.utc)
        raise NormalizationError(f"{field_name} must include a timezone offset or 'Z'")
    return dt.astimezone(timezone.utc)


def wazuh_level_to_severity(level: int) -> str:
    if isinstance(level, bool) or not isinstance(level, int) or level < 0:
        raise NormalizationError("Wazuh rule level must be a non-negative integer")
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


def _normalize_optional_ip(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    parsed = _clean_ip_candidate(raw)
    if not parsed:
        raise NormalizationError(f"{field_name} is not a valid IPv4/IPv6 address: {raw}")
    return parsed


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
    evidence_references: list[str] = field(default_factory=list)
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


def _build_evidence_references(
    raw_reference: str,
    combined_text: str,
    extra_refs: list[str] | None = None,
) -> list[str]:
    refs: list[str] = []
    if raw_reference and raw_reference.lower() not in {"unavailable", "n/a", "none", "unknown"}:
        refs.append(raw_reference)
    for sha in HASH_PATTERN.findall(combined_text or ""):
        token = f"sha256:{sha.lower()}"
        if token not in refs:
            refs.append(token)
    for item in extra_refs or []:
        cleaned = str(item).strip()
        if cleaned and cleaned not in refs:
            refs.append(cleaned)
    return refs


def normalize_security_event(
    event: SecurityEvent, extra_meta: dict[str, Any] | None = None
) -> NormalizedTelemetry:
    meta = dict(extra_meta or {})
    combined_text = f"{event.event_type} {event.description}"
    ips = extract_valid_ips(combined_text)
    src_ip = (
        _normalize_optional_ip(meta.get("source_ip"), "source_ip")
        if meta.get("source_ip")
        else (ips[0] if ips else None)
    )
    dst_ip = (
        _normalize_optional_ip(meta.get("destination_ip"), "destination_ip")
        if meta.get("destination_ip")
        else (ips[1] if len(ips) > 1 else None)
    )
    username = str(meta.get("username")).strip() if meta.get("username") else extract_username(combined_text)
    rule_id = str(meta.get("rule_id")).strip() if meta.get("rule_id") else None
    raw_ref = event.raw_reference.strip()

    return NormalizedTelemetry(
        event_id=event.event_id.strip(),
        timestamp=event.timestamp.astimezone(timezone.utc),
        host=event.host.strip(),
        source_tool=event.source_tool,
        event_type=event.event_type.strip(),
        severity=event.severity,
        description=event.description.strip(),
        raw_reference=raw_ref,
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=username or None,
        rule_id=rule_id or None,
        rule_groups=[str(g).strip() for g in (meta.get("rule_groups") or []) if str(g).strip()],
        evidence_references=_build_evidence_references(raw_ref, combined_text),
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
    raw_src = data_block.get("srcip") or agent_block.get("ip")
    src_ip = _normalize_optional_ip(raw_src, "source_ip") if raw_src else (ips[0] if ips else None)
    raw_dst = data_block.get("dstip")
    dst_ip = _normalize_optional_ip(raw_dst, "destination_ip") if raw_dst else (ips[1] if len(ips) > 1 else None)
    username = (
        str(data_block.get("srcuser") or data_block.get("dstuser")).strip()
        if (data_block.get("srcuser") or data_block.get("dstuser"))
        else extract_username(combined_text)
    )
    raw_ref = f"wazuh:alert:{alert.id}"

    return NormalizedTelemetry(
        event_id=event_id,
        timestamp=alert.timestamp.astimezone(timezone.utc),
        host=alert.agent.name,
        source_tool="Wazuh",
        event_type=event_type,
        severity=wazuh_level_to_severity(alert.rule.level),
        description=alert.rule.description,
        raw_reference=raw_ref,
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=username or None,
        rule_id=str(alert.rule.id),
        rule_groups=list(alert.rule.groups),
        rule_level=alert.rule.level,
        evidence_references=_build_evidence_references(raw_ref, combined_text),
        raw_metadata={"agent_id": agent_block.get("id"), "has_full_log": bool(full_log)},
    )


def _normalize_suricata_payload(payload: dict[str, Any]) -> NormalizedTelemetry:
    if not isinstance(payload, dict):
        raise NormalizationError("Suricata payload must be a JSON object")

    ts = _parse_iso_utc(payload.get("timestamp"), field_name="timestamp")
    alert_obj = payload.get("alert")
    if alert_obj is not None and not isinstance(alert_obj, dict):
        raise NormalizationError("Suricata 'alert' field must be an object when present")
    alert_dict = alert_obj if isinstance(alert_obj, dict) else {}

    eve_type = str(payload.get("event_type") or "").strip().lower()
    has_alert = bool(alert_dict)
    if has_alert:
        raw_sev = alert_dict.get("severity", 2)
    else:
        # Non-alert eve.json telemetry (dns/http/tls/flow) defaults to low severity unless explicit
        raw_sev = payload.get("severity")
        if raw_sev is None:
            raw_sev = 4
        elif isinstance(raw_sev, str):
            text_sev_map = {"critical": 1, "high": 2, "medium": 3, "low": 4}
            if raw_sev.strip().lower() not in text_sev_map:
                raise NormalizationError(f"Unsupported Suricata severity value: {raw_sev}")
            raw_sev = text_sev_map[raw_sev.strip().lower()]

    if isinstance(raw_sev, bool) or not isinstance(raw_sev, int):
        raise NormalizationError("Suricata alert.severity must be an integer (1-4)")
    sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
    if raw_sev not in sev_map:
        raise NormalizationError(f"Unsupported Suricata alert.severity value: {raw_sev}")
    severity = sev_map[raw_sev]

    event_id_raw = str(
        payload.get("event_id") or payload.get("flow_id") or payload.get("community_id") or ""
    ).strip()
    if not event_id_raw:
        raise NormalizationError("Suricata payload requires non-blank event_id or flow_id")

    in_iface = str(payload.get("in_iface") or "").strip()
    host_raw = str(
        payload.get("host")
        or payload.get("sensor")
        or payload.get("sensor_name")
        or (f"suricata-{in_iface}" if in_iface else "")
    ).strip()
    if not host_raw:
        raise NormalizationError("Suricata payload requires explicit host or sensor identifier")

    dns_dict = payload.get("dns") if isinstance(payload.get("dns"), dict) else {}
    http_dict = payload.get("http") if isinstance(payload.get("http"), dict) else {}
    tls_dict = payload.get("tls") if isinstance(payload.get("tls"), dict) else {}

    signature = str(alert_dict.get("signature") or payload.get("event_type") or "").strip()
    if not signature:
        raise NormalizationError("Suricata payload requires alert.signature or event_type")

    sig_id = alert_dict.get("signature_id")
    raw_ref = str(
        payload.get("raw_reference")
        or (f"suricata:sig:{sig_id}" if sig_id is not None else f"suricata:event:{event_id_raw}")
    ).strip()

    src_ip = _normalize_optional_ip(payload.get("src_ip") or payload.get("source_ip"), "src_ip")
    dst_ip = _normalize_optional_ip(payload.get("dest_ip") or payload.get("destination_ip"), "dest_ip")

    if payload.get("description"):
        description = str(payload["description"]).strip()
    else:
        desc_parts = [signature]
        category = str(alert_dict.get("category") or "").strip()
        if category:
            desc_parts.append(f"category={category}")
        action = str(alert_dict.get("action") or "").strip()
        if action:
            desc_parts.append(f"action={action}")
        proto = str(payload.get("proto") or "").strip()
        src_port = payload.get("src_port")
        dest_port = payload.get("dest_port")
        if src_ip or dst_ip:
            src_endpoint = f"{src_ip}:{src_port}" if src_ip and src_port is not None else (src_ip or "unknown")
            dst_endpoint = f"{dst_ip}:{dest_port}" if dst_ip and dest_port is not None else (dst_ip or "unknown")
            flow_label = f"{proto} " if proto else ""
            desc_parts.append(f"{flow_label}{src_endpoint} -> {dst_endpoint}".strip())
        if dns_dict.get("rrname"):
            desc_parts.append(f"dns_query={str(dns_dict['rrname']).strip()}")
        if http_dict.get("hostname"):
            http_url = str(http_dict.get("url") or "").strip()
            desc_parts.append(f"http={str(http_dict['hostname']).strip()}{http_url}")
        if tls_dict.get("sni"):
            desc_parts.append(f"tls_sni={str(tls_dict['sni']).strip()}")
        description = " | ".join(part for part in desc_parts if part)

    extra_refs = [f"flow:{payload['flow_id']}"] if payload.get("flow_id") else []
    if alert_dict.get("category"):
        extra_refs.append(f"category:{alert_dict['category']}")
    if payload.get("community_id"):
        extra_refs.append(f"community_id:{payload['community_id']}")
    if dns_dict.get("rrname"):
        extra_refs.append(f"dns:{str(dns_dict['rrname']).strip()}")
    if tls_dict.get("sni"):
        extra_refs.append(f"sni:{str(tls_dict['sni']).strip()}")

    return NormalizedTelemetry(
        event_id=event_id_raw if event_id_raw.startswith("SURICATA-") else f"SURICATA-{event_id_raw}",
        timestamp=ts,
        host=host_raw,
        source_tool="Suricata",
        event_type=signature[:200],
        severity=severity,
        description=description[:4000],
        raw_reference=raw_ref,
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=extract_username(description),
        rule_id=str(sig_id).strip() if sig_id is not None else None,
        rule_groups=[str(alert_dict["category"]).strip()]
        if alert_dict.get("category")
        else ([f"suricata_{eve_type}"] if eve_type else []),
        evidence_references=_build_evidence_references(raw_ref, description, extra_refs),
        raw_metadata={
            "proto": payload.get("proto"),
            "src_port": payload.get("src_port"),
            "dest_port": payload.get("dest_port"),
            "in_iface": in_iface or None,
            "action": alert_dict.get("action"),
            "eve_type": eve_type or None,
        },
    )


def normalize_suricata_payload(payload: dict[str, Any]) -> NormalizedTelemetry:
    """Public normalizer for Suricata eve.json alerts and telemetry."""
    return _normalize_suricata_payload(payload)


def _flatten_sysmon_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Flatten Winlogbeat and Windows Event / Wazuh-forwarded Sysmon wrappers without fabricating fields."""
    flat: dict[str, Any] = dict(payload)

    # 1. Winlogbeat envelope: { "@timestamp": ..., "winlog": { "event_id", "record_id", "computer_name", "event_data": {...} } }
    winlog = payload.get("winlog")
    if isinstance(winlog, dict):
        event_data = winlog.get("event_data") if isinstance(winlog.get("event_data"), dict) else {}
        for k, v in event_data.items():
            flat.setdefault(k, v)
        if winlog.get("event_id") is not None:
            flat.setdefault("EventID", winlog["event_id"])
        if winlog.get("record_id") is not None:
            flat.setdefault("EventRecordID", winlog["record_id"])
        if winlog.get("computer_name"):
            flat.setdefault("Computer", winlog["computer_name"])
        if payload.get("@timestamp") and not flat.get("timestamp"):
            flat["timestamp"] = payload["@timestamp"]

    # 2. Windows Event / Wazuh-forwarded envelope: { "data": { "win": { "system": {...}, "eventdata": {...} } } }
    data_block = payload.get("data")
    win_block = data_block.get("win") if isinstance(data_block, dict) and isinstance(data_block.get("win"), dict) else None
    sys_block = None
    ed_block = None
    if win_block is not None:
        sys_block = win_block.get("system") if isinstance(win_block.get("system"), dict) else {}
        ed_block = win_block.get("eventdata") if isinstance(win_block.get("eventdata"), dict) else {}
    elif isinstance(payload.get("System"), dict) or isinstance(payload.get("EventData"), dict):
        sys_block = payload.get("System") if isinstance(payload.get("System"), dict) else {}
        ed_block = payload.get("EventData") if isinstance(payload.get("EventData"), dict) else {}

    if isinstance(ed_block, dict):
        for k, v in ed_block.items():
            flat.setdefault(k, v)
    if isinstance(sys_block, dict):
        if sys_block.get("eventID") is not None:
            flat.setdefault("EventID", sys_block["eventID"])
        elif sys_block.get("EventID") is not None:
            flat.setdefault("EventID", sys_block["EventID"])
        if sys_block.get("eventRecordID") is not None:
            flat.setdefault("EventRecordID", sys_block["eventRecordID"])
        elif sys_block.get("EventRecordID") is not None:
            flat.setdefault("EventRecordID", sys_block["EventRecordID"])
        if sys_block.get("computer"):
            flat.setdefault("Computer", sys_block["computer"])
        elif sys_block.get("Computer"):
            flat.setdefault("Computer", sys_block["Computer"])
        if sys_block.get("systemTime") and not flat.get("timestamp") and not flat.get("UtcTime"):
            flat["timestamp"] = sys_block["systemTime"]
        elif sys_block.get("TimeCreated") and not flat.get("timestamp") and not flat.get("UtcTime"):
            flat["timestamp"] = sys_block["TimeCreated"]

    return flat


_SYSMON_EID_TITLES: dict[str, str] = {
    "1": "Sysmon Process Creation",
    "2": "Sysmon File Creation Time Changed",
    "3": "Sysmon Network Connection",
    "5": "Sysmon Process Terminated",
    "6": "Sysmon Driver Loaded",
    "7": "Sysmon Image Loaded",
    "8": "Sysmon CreateRemoteThread",
    "9": "Sysmon RawAccessRead",
    "10": "Sysmon Process Access",
    "11": "Sysmon File Created",
    "12": "Sysmon Registry Object Added/Deleted",
    "13": "Sysmon Registry Value Set",
    "14": "Sysmon Registry Key/Value Renamed",
    "15": "Sysmon File Create Stream Hash",
    "17": "Sysmon Pipe Created",
    "18": "Sysmon Pipe Connected",
    "22": "Sysmon DNS Query",
    "23": "Sysmon File Delete",
    "25": "Sysmon Process Tampering",
    "26": "Sysmon File Delete Detected",
}


def _normalize_sysmon_payload(raw_payload: dict[str, Any]) -> NormalizedTelemetry:
    if not isinstance(raw_payload, dict):
        raise NormalizationError("Sysmon payload must be a JSON object")
    payload = _flatten_sysmon_payload(raw_payload)

    event_id_raw = str(
        payload.get("event_id") or payload.get("RecordNumber") or payload.get("EventRecordID") or ""
    ).strip()
    if not event_id_raw:
        raise NormalizationError("Sysmon payload requires non-blank event_id or EventRecordID")

    if "timestamp" in payload and payload.get("timestamp") is not None:
        ts = _parse_iso_utc(payload.get("timestamp"), field_name="timestamp", allow_naive_utc=False)
    elif "UtcTime" in payload and payload.get("UtcTime") is not None:
        ts = _parse_iso_utc(payload.get("UtcTime"), field_name="UtcTime", allow_naive_utc=True)
    else:
        raise NormalizationError("Sysmon payload requires timestamp (ISO with TZ) or UtcTime")

    host_raw = str(payload.get("host") or payload.get("Computer") or "").strip()
    if not host_raw:
        raise NormalizationError("Sysmon payload requires non-blank host or Computer")

    sysmon_eid = str(payload.get("EventID") or "").strip()
    event_type = str(
        payload.get("event_type")
        or _SYSMON_EID_TITLES.get(sysmon_eid)
        or (f"Sysmon Event {sysmon_eid}" if sysmon_eid else "")
    ).strip()
    if not event_type:
        raise NormalizationError("Sysmon payload requires EventID or event_type")

    image = str(payload.get("Image") or payload.get("SourceImage") or "").strip()
    target_image = str(payload.get("TargetImage") or "").strip()
    parent_image = str(payload.get("ParentImage") or "").strip()
    cmd = str(payload.get("CommandLine") or "").strip()
    query_name = str(payload.get("QueryName") or "").strip()
    target_file = str(payload.get("TargetFilename") or "").strip()
    target_object = str(payload.get("TargetObject") or "").strip()
    details = str(payload.get("Details") or "").strip()
    pipe_name = str(payload.get("PipeName") or "").strip()
    dest_port = payload.get("DestinationPort")

    desc_parts = [str(payload.get("description") or "").strip()]
    if image:
        desc_parts.append(f"Image={image}")
    if parent_image:
        desc_parts.append(f"ParentImage={parent_image}")
    if target_image:
        desc_parts.append(f"TargetImage={target_image}")
    if cmd:
        desc_parts.append(f"CommandLine={cmd}")
    if query_name:
        desc_parts.append(f"QueryName={query_name}")
    if target_file:
        desc_parts.append(f"TargetFilename={target_file}")
    if target_object:
        desc_parts.append(f"TargetObject={target_object}")
    if details:
        desc_parts.append(f"Details={details}")
    if pipe_name:
        desc_parts.append(f"PipeName={pipe_name}")
    if dest_port is not None and str(dest_port).strip():
        desc_parts.append(f"DestinationPort={str(dest_port).strip()}")
    description = " | ".join(part for part in desc_parts if part)
    if not description:
        description = event_type

    sev_raw = str(payload.get("severity") or "").strip().lower()
    lower_desc = description.lower()
    if sev_raw:
        if sev_raw not in {"low", "medium", "high", "critical"}:
            raise NormalizationError(f"Unsupported Sysmon severity: {sev_raw}")
        severity = sev_raw
    elif (
        sysmon_eid in {"8", "10", "25"}
        or "lsass" in lower_desc
        or "encodedcommand" in lower_desc
        or "mimikatz" in lower_desc
        or "vssadmin delete shadows" in lower_desc
    ):
        severity = "high"
    elif sysmon_eid in {"1", "3", "6", "7", "11", "12", "13", "14", "15", "17", "18", "22"}:
        severity = "medium"
    else:
        severity = "low"

    raw_ref = str(
        payload.get("raw_reference")
        or (f"sysmon:eid:{sysmon_eid or 'unknown'}:record:{event_id_raw}")
    ).strip()

    src_ip = _normalize_optional_ip(payload.get("SourceIp") or payload.get("source_ip"), "SourceIp")
    dst_ip = _normalize_optional_ip(payload.get("DestinationIp") or payload.get("destination_ip"), "DestinationIp")
    user_raw = str(payload.get("User") or payload.get("SubjectUserName") or payload.get("username") or "").strip()
    rule_name = str(payload.get("RuleName") or payload.get("rule_id") or "").strip()

    extra_refs = []
    if image:
        extra_refs.append(f"process:{image}")
    if payload.get("Hashes"):
        extra_refs.append(f"hashes:{payload['Hashes']}")
    if query_name:
        extra_refs.append(f"dns:{query_name}")

    return NormalizedTelemetry(
        event_id=event_id_raw if event_id_raw.startswith("SYSMON-") else f"SYSMON-{event_id_raw}",
        timestamp=ts,
        host=host_raw,
        source_tool="Sysmon",
        event_type=event_type[:200],
        severity=severity,
        description=description[:4000],
        raw_reference=raw_ref,
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=user_raw or None,
        rule_id=rule_name or (f"Sysmon-EID-{sysmon_eid}" if sysmon_eid else None),
        rule_groups=[f"sysmon_eid_{sysmon_eid}"] if sysmon_eid else [],
        evidence_references=_build_evidence_references(raw_ref, description, extra_refs),
        raw_metadata={
            "sysmon_event_id": sysmon_eid or None,
            "image": image or None,
            "parent_image": parent_image or None,
            "process_id": payload.get("ProcessId"),
            "destination_port": dest_port,
        },
    )


def normalize_sysmon_payload(payload: dict[str, Any]) -> NormalizedTelemetry:
    """Public normalizer for flat, Winlogbeat, and Windows Event / Wazuh-forwarded Sysmon telemetry."""
    return _normalize_sysmon_payload(payload)


def normalize_generic_source_payload(payload: dict[str, Any]) -> NormalizedTelemetry:
    """Adapter supporting Sysmon, Suricata, and canonical SecurityEvent payloads with strict validation."""
    if not isinstance(payload, dict):
        raise NormalizationError("Payload must be a JSON object")

    source_raw = str(payload.get("source_tool") or payload.get("source") or "").strip().lower()
    if "suricata" in source_raw or ("alert" in payload and ("src_ip" in payload or "flow_id" in payload)):
        return _normalize_suricata_payload(payload)

    is_winlog_sysmon = isinstance(payload.get("winlog"), dict) and "sysmon" in str(
        payload["winlog"].get("channel") or ""
    ).lower()
    is_win_envelope_sysmon = isinstance(payload.get("data"), dict) and isinstance(payload["data"].get("win"), dict)
    is_sysmon_xml = isinstance(payload.get("System"), dict) and isinstance(payload.get("EventData"), dict)
    if (
        "sysmon" in source_raw
        or is_winlog_sysmon
        or is_win_envelope_sysmon
        or is_sysmon_xml
        or (
            "EventID" in payload
            and any(k in payload for k in ("Computer", "Image", "CommandLine", "UtcTime", "TargetImage"))
        )
    ):
        return _normalize_sysmon_payload(payload)

    try:
        event = SecurityEvent(**payload)
    except Exception as exc:
        raise NormalizationError(f"Canonical SecurityEvent validation failed: {exc}") from exc
    return normalize_security_event(event)
