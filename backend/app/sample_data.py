from datetime import datetime, timezone

from .database import database_connection, initialize_database

SAMPLE_EVENTS = [
    {
        "event_id": "SAMPLE-EVT-001",
        "host": "sample-endpoint-01",
        "source_tool": "Wazuh",
        "event_type": "Synthetic authentication anomaly",
        "severity": "medium",
        "description": "SYNTHETIC SAMPLE ONLY — generated locally for API testing; not a real detection.",
        "raw_reference": "sample:synthetic-auth-anomaly-001",
    },
    {
        "event_id": "SAMPLE-EVT-002",
        "host": "sample-server-01",
        "source_tool": "Sysmon",
        "event_type": "Synthetic process alert",
        "severity": "low",
        "description": "SYNTHETIC SAMPLE ONLY — generated locally for API testing; not a real detection.",
        "raw_reference": "sample:synthetic-process-alert-002",
    },
]

SAMPLE_ALERTS = [
    {
        "alert_id": "SAMPLE-ALT-001",
        "event_id": "SAMPLE-EVT-001",
        "title": "Synthetic authentication anomaly",
        "severity": "medium",
        "description": "SYNTHETIC SAMPLE ONLY — generated locally for dashboard preview; not a real alert.",
        "status": "open",
    },
    {
        "alert_id": "SAMPLE-ALT-002",
        "event_id": "SAMPLE-EVT-002",
        "title": "Synthetic process alert",
        "severity": "low",
        "description": "SYNTHETIC SAMPLE ONLY — generated locally for dashboard preview; not a real alert.",
        "status": "open",
    },
]


def main() -> None:
    initialize_database()
    sample_timestamp = (
        datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )
    with database_connection() as connection:
        for event in SAMPLE_EVENTS:
            connection.execute(
                """
                INSERT OR IGNORE INTO security_events (
                    event_id, timestamp, host, source_tool, event_type,
                    severity, description, raw_reference
                ) VALUES (
                    :event_id, :sample_timestamp, :host, :source_tool, :event_type,
                    :severity, :description, :raw_reference
                )
                ON CONFLICT(event_id) DO UPDATE SET timestamp = excluded.timestamp
                WHERE security_events.description LIKE 'SYNTHETIC SAMPLE ONLY%'
                """,
                {**event, "sample_timestamp": sample_timestamp},
            )
        for alert in SAMPLE_ALERTS:
            connection.execute(
                """
                INSERT OR IGNORE INTO alerts (
                    alert_id, event_id, title, severity, description, status, created_at
                ) VALUES (
                    :alert_id, :event_id, :title, :severity, :description, :status, :sample_timestamp
                )
                ON CONFLICT(alert_id) DO UPDATE SET created_at = excluded.created_at
                WHERE alerts.description LIKE 'SYNTHETIC SAMPLE ONLY%'
                """,
                {**alert, "sample_timestamp": sample_timestamp},
            )
    print(
        f"Inserted or retained {len(SAMPLE_EVENTS)} clearly labeled synthetic events "
        f"and {len(SAMPLE_ALERTS)} matching synthetic alerts."
    )


if __name__ == "__main__":
    main()
