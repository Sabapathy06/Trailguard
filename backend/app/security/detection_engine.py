from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .normalizer import NormalizedTelemetry

BENIGN_TEST_MARKERS = (
    "no security activity was performed",
    "routine healthcheck",
    "benign baseline",
    "scheduled heartbeat",
)

THREAT_OVERRIDE_MARKERS = (
    "mimikatz",
    "lsass",
    "reverse shell",
    "/etc/shadow",
    "container escape",
    "docker.sock",
    "xmrig",
    "brute force",
    "failed password",
    "kerberoast",
    "dns tunnel",
    "encodedcommand",
)

PLACEHOLDER_EVIDENCE_VALUES = {"", "unavailable", "n/a", "none", "unknown", "placeholder"}


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    mitre_id: str
    mitre_tactic: str
    mitre_technique: str
    severity: str
    weight: float
    pattern: re.Pattern[str]
    recommendations: tuple[str, ...]
    enabled: bool = True

    @classmethod
    def from_dict(cls, spec: dict[str, Any]) -> "DetectionRule":
        required = ("rule_id", "title", "mitre_id", "mitre_tactic", "mitre_technique", "severity", "pattern")
        missing = [key for key in required if not spec.get(key)]
        if missing:
            raise ValueError(f"Custom detection rule missing required fields: {', '.join(missing)}")
        severity = str(spec["severity"]).strip().lower()
        if severity not in SEVERITY_ORDER:
            raise ValueError(f"Invalid rule severity: {severity}")
        weight = float(spec.get("weight", 0.7))
        if not 0.0 <= weight <= 1.0:
            raise ValueError("Rule weight must be between 0.0 and 1.0")
        raw_pattern = spec["pattern"]
        compiled = raw_pattern if isinstance(raw_pattern, re.Pattern) else re.compile(str(raw_pattern), re.IGNORECASE)
        recs = tuple(str(r).strip() for r in spec.get("recommendations", []) if str(r).strip()) or (
            "Verify telemetry evidence reference and host process lineage before initiating containment.",
        )
        return cls(
            rule_id=str(spec["rule_id"]).strip(),
            title=str(spec["title"]).strip(),
            mitre_id=str(spec["mitre_id"]).strip(),
            mitre_tactic=str(spec["mitre_tactic"]).strip(),
            mitre_technique=str(spec["mitre_technique"]).strip(),
            severity=severity,
            weight=weight,
            pattern=compiled,
            recommendations=recs,
            enabled=bool(spec.get("enabled", True)),
        )


DETECTION_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="RULE-TG-001",
        title="Authentication Brute Force or Credential Spray",
        mitre_id="T1110",
        mitre_tactic="Credential Access",
        mitre_technique="Brute Force",
        severity="high",
        weight=0.78,
        pattern=re.compile(
            r"(brute[- ]?force|credential spray|failed password|authentication fail|invalid user|pam_unix.*failure|\b5710\b|\b5712\b|\b4625\b)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Review source IP authentication history and correlate successful logins for the targeted account.",
            "Consider staging temporary IP block or rate-limiting rule via SOAR approval queue.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-002",
        title="Privilege Escalation or Sudoers Modification",
        mitre_id="T1548",
        mitre_tactic="Privilege Escalation",
        mitre_technique="Abuse Elevation Control Mechanism",
        severity="critical",
        weight=0.92,
        pattern=re.compile(
            r"(sudoers|privilege escalation|\bsuid\b|\bsetuid\b|uac bypass|token impersonat|nt authority\\system|root shell|visudo)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Inspect UID/EUID transition chain and verify authorized change ticket for privilege elevation.",
            "Audit `/etc/sudoers` or privileged group memberships on the target host.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-003",
        title="Suspicious Interpreter or Encoded Command Execution",
        mitre_id="T1059",
        mitre_tactic="Execution",
        mitre_technique="Command and Scripting Interpreter",
        severity="high",
        weight=0.84,
        pattern=re.compile(
            r"(encodedcommand|\s-enc\b|base64\s+-d|bash\s+-i|/dev/tcp|reverse shell|powershell.*hidden|curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash))",
            re.IGNORECASE,
        ),
        recommendations=(
            "Decode full command arguments and capture parent/child process lineage from EDR/Sysmon.",
            "Stage host isolation proposal if unauthorized interactive shell or payload download is confirmed.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-004",
        title="Container Breakout or Host Namespace Escape Attempt",
        mitre_id="T1611",
        mitre_tactic="Privilege Escalation",
        mitre_technique="Escape to Host",
        severity="critical",
        weight=0.95,
        pattern=re.compile(
            r"(container escape|docker\.sock|privileged container|cgroups.*release_agent|nsenter|mount\s+.*host|cap_sys_admin)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Terminate or quarantine the offending container pod immediately after capturing runtime state.",
            "Verify host kernel socket and daemon permissions across cluster nodes.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-005",
        title="DNS Tunneling or C2 Outbound Beaconing",
        mitre_id="T1071",
        mitre_tactic="Command and Control",
        mitre_technique="Application Layer Protocol",
        severity="high",
        weight=0.86,
        pattern=re.compile(
            r"(dns tunnel|\bbeacon(?:ing)?\b|\bc2\b|command[- ]and[- ]control|exfil(?:tration)?|high[- ]entropy dns|cobalt\s*strike|sliver|meterpreter)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Inspect DNS query entropy, outbound byte ratios, and Suricata/Zeek flow logs to the destination.",
            "Stage egress domain/IP block in firewall queue pending analyst confirmation.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-006",
        title="Credential Dumping or Sensitive Auth Store Access",
        mitre_id="T1003",
        mitre_tactic="Credential Access",
        mitre_technique="OS Credential Dumping",
        severity="critical",
        weight=0.96,
        pattern=re.compile(
            r"(mimikatz|lsass|procdump|/etc/shadow|sam\s+dump|ntds\.dit|kerberoast|sekurlsa)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Treat affected host credentials as potentially compromised and initiate password/key rotation.",
            "Isolate source endpoint and collect volatile memory / process dump evidence.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-007",
        title="Persistence Mechanism via Startup, Cron, or /dev/shm",
        mitre_id="T1053",
        mitre_tactic="Persistence",
        mitre_technique="Scheduled Task/Job",
        severity="high",
        weight=0.79,
        pattern=re.compile(
            r"(crontab|/etc/cron|systemd.*service|schtasks|runkey|hkcu\\software\\microsoft\\windows\\currentversion\\run|/dev/shm/|xmrig)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Verify file hash and digital signature of newly scheduled or `/dev/shm` resident binaries.",
            "Remove unauthorized startup entries only under approved incident containment workflow.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-008",
        title="Network Reconnaissance or Lateral Movement Probe",
        mitre_id="T1021",
        mitre_tactic="Lateral Movement",
        mitre_technique="Remote Services",
        severity="medium",
        weight=0.68,
        pattern=re.compile(
            r"(port scan|\bnmap\b|\bmasscan\b|lateral movement|psexec|wmiexec|winrm|smb\s+spray|ssh\s+pivot)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Map all internal destination hosts contacted by the source IP in the last 60 minutes.",
            "Validate whether reconnaissance originated from an authorized vulnerability scanner.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-009",
        title="External USB or Removable Device Connected",
        mitre_id="T1092",
        mitre_tactic="Command and Control",
        mitre_technique="Communication Through Removable Media",
        severity="high",
        weight=0.72,
        pattern=re.compile(
            r"(\b60227\b|new external device was recognized|external (?:usb|storage )?device.{0,24}(?:recognized|connected|inserted))",
            re.IGNORECASE,
        ),
        recommendations=(
            "Verify the device manufacturer, model, and deviceId against authorized workstation peripherals.",
            "Confirm with the host owner that plugging in the removable device was intentional.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-010",
        title="External USB Storage Device Removed",
        mitre_id="T1092",
        mitre_tactic="Command and Control",
        mitre_technique="Communication Through Removable Media",
        severity="medium",
        weight=0.58,
        pattern=re.compile(
            r"(\b100603\b|external (?:usb )?(?:storage )?device.{0,24}(?:removed|disconnected|unplugged))",
            re.IGNORECASE,
        ),
        recommendations=(
            "Correlate this removal with its preceding device insertion event and check for unexpected large file transfers.",
            "Confirm with the host owner that removing the external storage device was authorized.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-011",
        title="Sensor or Log Tampering Detected",
        mitre_id="T1562.001",
        mitre_tactic="Defense Evasion",
        mitre_technique="Impair Defenses: Disable or Modify Tools",
        severity="critical",
        weight=0.95,
        pattern=re.compile(
            r"(\b1102\b|\b10062[0-9]\b|audit log was cleared|wevtutil\s+cl|clear-eventlog|stop-service\s+.*wazuh|wazuhsvc.{0,24}(?:stopped|disabled|terminated|tampered)|sysmon(?:64)?.{0,24}(?:stopped|disabled|unloaded|deleted)|suricata.{0,24}(?:stopped|killed|terminated|tampered)|ossec\.conf.{0,24}(?:modified|deleted|tampered)|agent heartbeat lost|anti[- ]tamper)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Verify immediately whether an authorized administrator restarted security monitoring or maintenance occurred.",
            "Inspect endpoint process history, restore stopped Wazuh/Sysmon/Suricata services, and preserve intact log copies.",
        ),
    ),
    DetectionRule(
        rule_id="RULE-TG-012",
        title="Restricted Folder File Added & Analyzed",
        mitre_id="T1005",
        mitre_tactic="Collection",
        mitre_technique="Data from Local System",
        severity="high",
        weight=0.82,
        pattern=re.compile(
            r"(restricted[- ]?zone|restricted folder|file capture|disguised with extension|double extension disguise|quarantined|file_capture_analysis)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Review the file SHA-256 hash, detected file type mismatch, and static risk findings before opening the file.",
            "Confirm with the host owner whether placing this file inside the restricted folder was authorized.",
        ),
    ),
)

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class DetectionResult:
    matched_rules: list[dict[str, str]] = field(default_factory=list)
    matched_indicators: list[str] = field(default_factory=list)
    mitre_phases: list[dict[str, str]] = field(default_factory=list)
    should_generate_alert: bool = False
    effective_severity: str = "low"
    rule_weight: float = 0.0
    is_benign_test_event: bool = False
    has_raw_evidence: bool = True
    confidence_note: str = ""
    recommendations: list[str] = field(default_factory=list)
    rationale: str = ""


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 1) >= SEVERITY_ORDER.get(b, 1) else b


class DetectionEngine:
    """Configurable deterministic rule engine supporting custom rule registration and enable/disable controls."""

    def __init__(
        self,
        rules: Iterable[DetectionRule] = DETECTION_RULES,
        disabled_rule_ids: Iterable[str] = (),
        min_severity: str = "low",
    ) -> None:
        if min_severity not in SEVERITY_ORDER:
            raise ValueError(f"Unsupported min_severity: {min_severity}")
        self._rules: list[DetectionRule] = list(rules)
        self.disabled_rule_ids: set[str] = {r.strip() for r in disabled_rule_ids if r.strip()}
        self.min_severity = min_severity

    def register_rule(self, rule: DetectionRule) -> None:
        self._rules = [r for r in self._rules if r.rule_id != rule.rule_id]
        self._rules.append(rule)

    def register_rule_from_dict(self, spec: dict[str, Any]) -> DetectionRule:
        rule = DetectionRule.from_dict(spec)
        self.register_rule(rule)
        return rule

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        if enabled:
            self.disabled_rule_ids.discard(rule_id)
        else:
            self.disabled_rule_ids.add(rule_id)

    def list_rules(self) -> list[DetectionRule]:
        return [r for r in self._rules if r.enabled and r.rule_id not in self.disabled_rule_ids]

    def evaluate(self, telemetry: NormalizedTelemetry) -> DetectionResult:
        searchable = " ".join(
            [
                telemetry.event_type,
                telemetry.description,
                telemetry.raw_reference,
                telemetry.rule_id or "",
                " ".join(telemetry.rule_groups),
            ]
        )
        lower_desc = telemetry.description.lower()
        lower_searchable = searchable.lower()
        has_benign_marker = any(marker in lower_desc for marker in BENIGN_TEST_MARKERS)
        has_threat_override = any(marker in lower_searchable for marker in THREAT_OVERRIDE_MARKERS)
        has_raw_evidence = bool(
            telemetry.raw_reference
            and telemetry.raw_reference.strip().lower() not in PLACEHOLDER_EVIDENCE_VALUES
        )

        if has_benign_marker and not has_threat_override:
            return DetectionResult(
                matched_rules=[],
                matched_indicators=[],
                mitre_phases=[],
                should_generate_alert=False,
                effective_severity=telemetry.severity,
                rule_weight=0.0,
                is_benign_test_event=True,
                has_raw_evidence=has_raw_evidence,
                confidence_note="Declared benign baseline marker matched; alert generation suppressed.",
                recommendations=[
                    "No threat detection rule fired; event contains a declared non-activity test marker."
                ],
                rationale="Suppressed alert generation for declared non-security test/baseline event.",
            )

        matched_rules: list[dict[str, str]] = []
        matched_indicators: list[str] = []
        mitre_phases: list[dict[str, str]] = []
        recommendations: list[str] = []
        effective_severity = telemetry.severity
        max_weight = 0.0

        for rule in self.list_rules():
            if SEVERITY_ORDER.get(rule.severity, 1) < SEVERITY_ORDER[self.min_severity]:
                continue
            match = rule.pattern.search(searchable)
            if match:
                matched_token = match.group(0).strip()
                trigger_reason = f"Matched indicator '{matched_token}' in normalized telemetry text"
                if matched_token and matched_token not in matched_indicators:
                    matched_indicators.append(matched_token)
                matched_rules.append(
                    {
                        "rule_id": rule.rule_id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "mitre_id": rule.mitre_id,
                        "mitre_tactic": rule.mitre_tactic,
                        "matched_text": matched_token,
                        "trigger_reason": trigger_reason,
                    }
                )
                mitre_phases.append(
                    {
                        "phase": rule.mitre_tactic,
                        "code": rule.mitre_id,
                        "title": rule.mitre_technique,
                        "detail": f"Matched by {rule.rule_id} ({matched_token}): {rule.title}",
                        "color": "critical" if rule.severity == "critical" else "high",
                    }
                )
                effective_severity = _max_severity(effective_severity, rule.severity)
                max_weight = max(max_weight, rule.weight)
                for rec in rule.recommendations:
                    if rec not in recommendations:
                        recommendations.append(rec)

        if not matched_rules and telemetry.severity in {"high", "critical"}:
            matched_rules.append(
                {
                    "rule_id": "RULE-TG-SEV",
                    "title": "High/Critical Normalized Telemetry Severity Threshold",
                    "severity": telemetry.severity,
                    "mitre_id": "TA0001",
                    "mitre_tactic": "Triage Priority",
                    "matched_text": telemetry.severity,
                    "trigger_reason": f"Normalized severity='{telemetry.severity}' meets alert threshold",
                }
            )
            max_weight = 0.72 if telemetry.severity == "critical" else 0.58
            recommendations.append(
                "Verify raw sensor event reference and host process tree before initiating containment."
            )

        if not has_raw_evidence:
            confidence_note = (
                "Raw sensor evidence reference unavailable or placeholder; analyst verification required before escalation."
            )
            caution_step = (
                "Raw telemetry reference is missing/placeholder; retrieve source host logs before confirming malicious intent."
            )
            if caution_step not in recommendations:
                recommendations.append(caution_step)
        elif matched_rules:
            confidence_note = (
                f"Deterministic rule indicators verified against evidence reference ({telemetry.raw_reference})."
            )
        else:
            confidence_note = "Stored as baseline telemetry; no detection signatures matched."

        should_generate = bool(matched_rules) or telemetry.severity in {"high", "critical"}
        rationale = (
            f"Matched {len(matched_rules)} detection rule(s): "
            + ", ".join(r["rule_id"] for r in matched_rules)
            + (f" (indicators: {', '.join(matched_indicators)})" if matched_indicators else "")
            if matched_rules
            else "No detection rule signature triggered; telemetry stored for baseline correlation."
        )

        return DetectionResult(
            matched_rules=matched_rules,
            matched_indicators=matched_indicators,
            mitre_phases=mitre_phases,
            should_generate_alert=should_generate,
            effective_severity=effective_severity,
            rule_weight=max_weight,
            is_benign_test_event=False,
            has_raw_evidence=has_raw_evidence,
            confidence_note=confidence_note,
            recommendations=recommendations,
            rationale=rationale,
        )


DEFAULT_DETECTION_ENGINE = DetectionEngine()


def evaluate_detection(telemetry: NormalizedTelemetry) -> DetectionResult:
    return DEFAULT_DETECTION_ENGINE.evaluate(telemetry)
