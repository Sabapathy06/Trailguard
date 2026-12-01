from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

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
