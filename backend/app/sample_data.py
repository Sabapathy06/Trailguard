from .database import database_connection, initialize_database

SAMPLE_EVENTS = [
    {
        "event_id": "SAMPLE-EVT-001",
        "timestamp": "2026-01-15T10:00:00Z",
        "host": "sample-endpoint-01",
        "source_tool": "Wazuh",
        "event_type": "Synthetic authentication anomaly",
        "severity": "medium",
        "description": "SYNTHETIC SAMPLE ONLY — generated locally for API testing; not a real detection.",
        "raw_reference": "sample:synthetic-auth-anomaly-001",
    },
    {
        "event_id": "SAMPLE-EVT-002",
        "timestamp": "2026-01-15T10:05:00Z",
        "host": "sample-server-01",
        "source_tool": "Sysmon",
        "event_type": "Synthetic process alert",
        "severity": "low",
        "description": "SYNTHETIC SAMPLE ONLY — generated locally for API testing; not a real detection.",
        "raw_reference": "sample:synthetic-process-alert-002",
    },
]


def main() -> None:
    initialize_database()
    with database_connection() as connection:
        for event in SAMPLE_EVENTS:
            connection.execute(
                """
                INSERT OR IGNORE INTO security_events (
                    event_id, timestamp, host, source_tool, event_type,
                    severity, description, raw_reference
                ) VALUES (
                    :event_id, :timestamp, :host, :source_tool, :event_type,
                    :severity, :description, :raw_reference
                )
                """,
                event,
            )
    print(f"Inserted or retained {len(SAMPLE_EVENTS)} clearly labeled synthetic sample events.")


if __name__ == "__main__":
    main()
