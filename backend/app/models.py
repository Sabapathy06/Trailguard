from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]
SourceTool = Literal["Wazuh", "Sysmon", "Suricata"]
UserRole = Literal["admin", "analyst", "viewer"]
AlertStatusType = Literal["active", "open", "triaged", "false_positive", "proposal_staged"]


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=100)
    timestamp: datetime
    host: str = Field(min_length=1, max_length=255)
    source_tool: SourceTool
    event_type: str = Field(min_length=1, max_length=200)
    severity: Severity
    description: str = Field(min_length=1, max_length=4000)
    raw_reference: str = Field(min_length=1, max_length=2048)

    @field_validator("event_id", "host", "source_tool", "event_type", "description", "raw_reference")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("timestamp")
    @classmethod
    def require_timezone_and_normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class WazuhAgent(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1, max_length=255)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("agent name must not be blank")
        return normalized


class WazuhRule(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | int
    level: int = Field(ge=0, le=15)
    description: str = Field(min_length=1, max_length=4000)
    groups: list[str] = Field(default_factory=list)

    @field_validator("id", mode="before")
    @classmethod
    def normalize_id(cls, value: object) -> str:
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError("rule id must be a string or integer")
        normalized = str(value).strip()
        if not normalized or len(normalized) > 100:
            raise ValueError("rule id must contain 1 to 100 characters")
        return normalized

    @field_validator("description")
    @classmethod
    def normalize_description(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("rule description must not be blank")
        return normalized

    @field_validator("groups")
    @classmethod
    def validate_groups(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(len(value) > 200 for value in normalized):
            raise ValueError("rule groups must not exceed 200 characters")
        return normalized


class WazuhAlertInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    timestamp: datetime
    agent: WazuhAgent
    rule: WazuhRule

    @field_validator("id", mode="before")
    @classmethod
    def normalize_id(cls, value: object) -> str:
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError("alert id must be a string or integer")
        normalized = str(value).strip()
        if not normalized or len(normalized) > 90:
            raise ValueError("alert id must contain 1 to 90 characters")
        return normalized

    @field_validator("timestamp")
    @classmethod
    def require_timezone_and_normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class Alert(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    alert_id: str
    event_id: str
    title: str
    severity: Severity
    description: str
    status: str
    created_at: datetime
    is_simulated: bool = Field(default=False, serialization_alias="isSimulated")
    host: str | None = None
    source_tool: str | None = None
    event_type: str | None = None
    raw_reference: str | None = None
    anomaly_score: int | None = None
    model_version: str | None = None
    investigation_status: str | None = None
    ai_explanation: str | None = None
    recommended_steps: list[str] | None = None
    detection_rules: list[str] | None = None


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatusType


class IncidentTimelineEntry(BaseModel):
    timestamp: str
    title: str
    badge: str
    severity: str
    description: str


class IncidentNoteModel(BaseModel):
    id: str
    content: str
    author: str
    timestamp: str


class IncidentSignalModel(BaseModel):
    eventId: str
    timestamp: str
    host: str
    sourceTool: str
    sourceColor: Literal["secondary", "primary", "critical"] = "primary"
    classification: str
    severity: Literal["CRIT", "HIGH", "MED", "LOW"]
    rawReference: str


class Incident(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    title: str
    description: str
    severity: Severity
    status: str
    created_at: datetime
    updated_at: datetime
    host: str | None = None
    assignee: str | None = None
    linked_event_id: str | None = None
    linked_alert_id: str | None = None
    tactics: list[str] = Field(default_factory=list)
    recommendation: str | None = None
    investigation_status: str | None = None
    anomaly_score: int | None = None
    timeline: list[IncidentTimelineEntry] = Field(default_factory=list)
    notes: list[IncidentNoteModel] = Field(default_factory=list)
    signals: list[IncidentSignalModel] = Field(default_factory=list)


class IncidentNoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=2000)

    @field_validator("content")
    @classmethod
    def not_blank(cls, v: str) -> str:
        c = v.strip()
        if not c:
            raise ValueError("Note content must not be blank")
        return c


IncidentStatus = Literal["open", "investigating", "resolved"]


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1, max_length=4000)
    severity: Severity
    status: IncidentStatus = "open"
    alert_ids: list[str] = Field(default_factory=list, max_length=100)
    event_ids: list[str] = Field(default_factory=list, max_length=100)
    host: str | None = Field(default=None, max_length=255)
    assignee: str | None = Field(default="Unassigned", max_length=120)
    linked_event_id: str | None = Field(default=None, max_length=100)
    linked_alert_id: str | None = Field(default=None, max_length=100)
    tactics: list[str] = Field(default_factory=list, max_length=30)
    recommendation: str | None = Field(default=None, max_length=1000)

    @field_validator("title", "description")
    @classmethod
    def reject_blank_text(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("must not be blank")
        return normalized

    @field_validator("alert_ids", "event_ids")
    @classmethod
    def reject_blank_association_ids(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(not value for value in normalized):
            raise ValueError("association IDs must not be blank")
        if len(set(normalized)) != len(normalized):
            raise ValueError("association IDs must not contain duplicates")
        return normalized


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, min_length=1, max_length=4000)
    severity: Severity | None = None
    status: IncidentStatus | None = None
    assignee: str | None = Field(default=None, max_length=120)
    investigation_status: str | None = Field(default=None, max_length=100)
    recommendation: str | None = Field(default=None, max_length=1000)

    @field_validator("title", "description")
    @classmethod
    def reject_blank_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return value
        normalized = value.strip()
        if not normalized:
            raise ValueError("must not be blank")
        return normalized

    @model_validator(mode="after")
    def reject_null_updates(self) -> "IncidentUpdate":
        if any(value is None for value in self.model_dump(exclude_unset=True).values()):
            raise ValueError("updated fields must not be null")
        return self


class IncidentHistoryEntry(BaseModel):
    history_id: int
    incident_id: str
    previous_status: str | None
    new_status: str
    changed_at: datetime
    change_reason: str


class IncidentDetail(Incident):
    alert_ids: list[str]
    event_ids: list[str]
    history: list[IncidentHistoryEntry]


class WazuhIngestionResult(BaseModel):
    event: SecurityEvent
    alert: Alert | None = None
    correlated_incident_id: str | None = None
    anomaly_score: int | None = None


class EvidenceClaim(BaseModel):
    statement: str
    evidence_ids: list[str] = Field(default_factory=list)
    rejected_evidence_ids: list[str] = Field(default_factory=list)
    verified: bool = False


class EventAnalysis(BaseModel):
    event_id: str
    input_event_reference: str
    score: int = Field(ge=0, le=100)
    severity: Severity
    model_version: str
    explanation: str
    recommendations: list[str]
    analyzed_at: datetime
    is_ai_generated: bool = False
    ai_provider: str = "local-evidence-synthesis"
    provider_status: str = "unconfigured"
    correlated_event_ids: list[str] = Field(default_factory=list)
    detection_rules: list[str] = Field(default_factory=list)
    mitre_phases: list[dict[str, Any]] = Field(default_factory=list)
    analysis_confidence: int | None = Field(default=None, ge=0, le=100)
    evidence_claims: list[EvidenceClaim] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    prompt_injection_signals: list[str] = Field(default_factory=list)
    uncertain_flags: list[str] = Field(default_factory=list)


class SoarProposalCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=3, max_length=200)
    target: str = Field(min_length=1, max_length=255)
    source_ref: str = Field(min_length=1, max_length=255)
    risk: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    incident_id: str | None = Field(default=None, max_length=100)
    alert_id: str | None = Field(default=None, max_length=100)


class SoarDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str | None = Field(default=None, max_length=500)
    execute_live: bool = False


class SoarAction(BaseModel):
    action_id: str
    action: str
    target: str
    source_ref: str
    incident_id: str | None = None
    alert_id: str | None = None
    risk: Literal["HIGH", "MEDIUM", "LOW"]
    execution_mode: str
    status: Literal["PENDING", "APPROVED_DRY_RUN", "EXECUTED", "REJECTED"]
    requested_by: str
    reviewed_by: str | None = None
    review_note: str | None = None
    action_kind: str | None = None
    execution_detail: str | None = None
    can_rollback: bool = False
    rolled_back_at: datetime | None = None
    rolled_back_by: str | None = None
    created_at: datetime
    updated_at: datetime


class AuditLogEntry(BaseModel):
    audit_id: str
    timestamp: datetime
    actor: str
    action: str
    target: str
    outcome: Literal["SUCCESS", "QUEUED", "FLAGGED"]
    entry_hash: str
    details: dict[str, Any] | None = None


class AuthBootstrapRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(default="SOC Lead Admin", min_length=2, max_length=100)


class AuthLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class AuthUserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    role: UserRole
    display_name: str = Field(min_length=2, max_length=100)


class AuthUserPublic(BaseModel):
    user_id: str
    username: str
    role: UserRole
    display_name: str
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in_seconds: int
    user: AuthUserPublic


class MlTrainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include_synthetic_baseline: bool = False


ComponentStatus = Literal["running", "stopped", "disabled", "tampered", "unknown", "not_installed"]


class AgentHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=128)
    agent_id: str | None = Field(default=None, max_length=32)
    wazuh_status: ComponentStatus = "unknown"
    suricata_status: ComponentStatus = "unknown"
    forwarder_status: ComponentStatus = "unknown"
    wifi_ip: str | None = Field(default=None, max_length=64)
    os_version: str | None = Field(default=None, max_length=128)
    expected_interval_seconds: int = Field(default=60, ge=15, le=3600)
    tamper_event: str | None = Field(default=None, max_length=500)

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("host must not be blank")
        return cleaned


class AgentHealthStatus(BaseModel):
    host: str
    agent_id: str | None = None
    overall_status: Literal["online", "degraded", "offline"]
    wazuh_status: str
    suricata_status: str
    forwarder_status: str
    wifi_ip: str | None = None
    os_version: str | None = None
    last_seen_at: str
    seconds_since_heartbeat: int
    expected_interval_seconds: int
    alerted_offline: bool


class FileCaptureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=128)
    file_name: str = Field(min_length=1, max_length=255)
    file_path: str = Field(min_length=1, max_length=1024)
    size_bytes: int = Field(ge=0, le=50_000_000_000)
    sha256: str = Field(min_length=64, max_length=64)
    magic_header: str | None = Field(default=None, max_length=64)
    entropy: float = Field(default=0.0, ge=0.0, le=8.0)
    content_preview: str | None = Field(default=None, max_length=32000)
    quarantined: bool = False
    quarantine_path: str | None = Field(default=None, max_length=1024)
    captured_by: str | None = Field(default=None, max_length=128)

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not all(ch in "0123456789abcdef" for ch in cleaned):
            raise ValueError("sha256 must be a valid 64-character hex digest")
        return cleaned

    @field_validator("host", "file_name", "file_path")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned


class FileCaptureRecord(BaseModel):
    capture_id: str
    host: str
    file_name: str
    file_path: str
    extension: str
    size_bytes: int
    sha256: str
    magic_header: str | None = None
    detected_type: str
    entropy: float
    risk_score: int
    verdict: Literal["clean", "suspicious", "malicious"]
    findings: list[str]
    quarantined: bool
    quarantine_path: str | None = None
    captured_by: str | None = None
    captured_at: str
    event_id: str | None = None
    alert_id: str | None = None


