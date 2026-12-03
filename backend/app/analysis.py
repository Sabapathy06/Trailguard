from datetime import datetime, timezone
from typing import Protocol

from .models import EventAnalysis, SecurityEvent

MODEL_VERSION = "severity-priority-v1"

SEVERITY_SCORES = {
    "low": 10,
    "medium": 35,
    "high": 65,
    "critical": 90,
}


class EventInvestigator(Protocol):
    def investigate(self, event: SecurityEvent) -> EventAnalysis:
        """Return a structured investigation for one normalized event."""


class RuleBasedInvestigator:
    def investigate(self, event: SecurityEvent) -> EventAnalysis:
        score = SEVERITY_SCORES[event.severity]
        recommendations = [
            "Review the original source event and surrounding events before deciding on a response."
        ]
        if event.severity in {"high", "critical"}:
            recommendations.append(
                "Prioritize analyst review; this score alone does not confirm malicious activity."
            )

        return EventAnalysis(
            event_id=event.event_id,
            input_event_reference=event.raw_reference,
            score=score,
            severity=event.severity,
            model_version=MODEL_VERSION,
            explanation=(
                f"Priority score {score}/100 is mapped from the event's normalized "
                f"'{event.severity}' severity only. It is not a probability, independent "
                "detection, or confirmation of malicious activity."
            ),
            recommendations=recommendations,
            analyzed_at=datetime.now(timezone.utc),
        )
