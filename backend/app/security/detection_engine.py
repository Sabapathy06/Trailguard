from __future__ import annotations

import re
from dataclasses import dataclass, field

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
            r"(brute[- ]?force|credential spray|failed password|authentication fail|invalid user|pam_unix.*failure|5710|5712|4625)",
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
            r"(sudoers|privilege escalation|suid|setuid|uac bypass|token impersonat|nt authority\\system|root shell|visudo)",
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
            r"(encodedcommand|-enc\b|base64\s+-d|bash\s+-i|/dev/tcp|reverse shell|powershell.*hidden|curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash))",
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
            r"(dns tunnel|beacon|c2|command[- ]and[- ]control|exfil|high[- ]entropy dns|cobalt|sliver|meterpreter)",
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
            r"(port scan|nmap|masscan|lateral movement|psexec|wmiexec|winrm|smb\s+spray|ssh\s+pivot)",
            re.IGNORECASE,
        ),
        recommendations=(
            "Map all internal destination hosts contacted by the source IP in the last 60 minutes.",
            "Validate whether reconnaissance originated from an authorized vulnerability scanner.",
        ),
    ),
)

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class DetectionResult:
    matched_rules: list[dict[str, str]] = field(default_factory=list)
    mitre_phases: list[dict[str, str]] = field(default_factory=list)
    should_generate_alert: bool = False
    effective_severity: str = "low"
    rule_weight: float = 0.0
    is_benign_test_event: bool = False
    recommendations: list[str] = field(default_factory=list)
    rationale: str = ""


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 1) >= SEVERITY_ORDER.get(b, 1) else b


def evaluate_detection(telemetry: NormalizedTelemetry) -> DetectionResult:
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
    has_benign_marker = any(marker in lower_desc for marker in BENIGN_TEST_MARKERS)
    has_threat_override = any(marker in searchable.lower() for marker in THREAT_OVERRIDE_MARKERS)

    if has_benign_marker and not has_threat_override:
        return DetectionResult(
            matched_rules=[],
            mitre_phases=[],
            should_generate_alert=False,
            effective_severity=telemetry.severity,
            rule_weight=0.0,
            is_benign_test_event=True,
            recommendations=[
                "No threat detection rule fired; event contains a declared non-activity test marker."
            ],
            rationale="Suppressed alert generation for declared non-security test/baseline event.",
        )

    matched_rules: list[dict[str, str]] = []
    mitre_phases: list[dict[str, str]] = []
    recommendations: list[str] = []
    effective_severity = telemetry.severity
    max_weight = 0.0

    for rule in DETECTION_RULES:
        if rule.pattern.search(searchable):
            matched_rules.append(
                {
                    "rule_id": rule.rule_id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "mitre_id": rule.mitre_id,
                    "mitre_tactic": rule.mitre_tactic,
                }
            )
            mitre_phases.append(
                {
                    "phase": rule.mitre_tactic,
                    "code": rule.mitre_id,
                    "title": rule.mitre_technique,
                    "detail": f"Matched by {rule.rule_id}: {rule.title}",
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
            }
        )
        max_weight = 0.72 if telemetry.severity == "critical" else 0.58
        recommendations.append(
            "Verify raw sensor event reference and host process tree before initiating containment."
        )

    should_generate = bool(matched_rules) or telemetry.severity in {"high", "critical"}
    rationale = (
        f"Matched {len(matched_rules)} detection rule(s): "
        + ", ".join(r["rule_id"] for r in matched_rules)
        if matched_rules
        else "No detection rule signature triggered; telemetry stored for baseline correlation."
    )

    return DetectionResult(
        matched_rules=matched_rules,
        mitre_phases=mitre_phases,
        should_generate_alert=should_generate,
        effective_severity=effective_severity,
        rule_weight=max_weight,
        is_benign_test_event=False,
        recommendations=recommendations,
        rationale=rationale,
    )
