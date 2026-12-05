from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]
SourceTool = Literal["Wazuh", "Sysmon", "Suricata"]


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
    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    event_id: str
    title: str
    severity: Severity
    description: str
    status: str
    created_at: datetime
    is_simulated: bool = Field(default=False, serialization_alias="isSimulated")


class Incident(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    title: str
    description: str
    severity: Severity
    status: str
    created_at: datetime
    updated_at: datetime


IncidentStatus = Literal["open", "investigating", "resolved"]


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1, max_length=4000)
    severity: Severity
    status: IncidentStatus = "open"
    alert_ids: list[str] = Field(default_factory=list, max_length=100)
    event_ids: list[str] = Field(default_factory=list, max_length=100)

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
    alert: Alert


class EventAnalysis(BaseModel):
    event_id: str
    input_event_reference: str
    score: int = Field(ge=0, le=100)
    severity: Severity
    model_version: str
    explanation: str
    recommendations: list[str]
    analyzed_at: datetime
