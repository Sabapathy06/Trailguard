import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

DEFAULT_DATABASE_PATH = Path(__file__).resolve().parents[1] / "data" / "trailguard.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    description TEXT NOT NULL,
    raw_reference TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES security_events(event_id),
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    host TEXT,
    source_tool TEXT,
    event_type TEXT,
    raw_reference TEXT,
    anomaly_score INTEGER,
    model_version TEXT,
    investigation_status TEXT,
    ai_explanation TEXT,
    recommended_steps_json TEXT,
    detection_rules_json TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    host TEXT,
    assignee TEXT,
    linked_event_id TEXT,
    linked_alert_id TEXT,
    tactics_json TEXT,
    recommendation TEXT,
    investigation_status TEXT,
    anomaly_score INTEGER
);

CREATE TABLE IF NOT EXISTS event_analyses (
    event_id TEXT PRIMARY KEY REFERENCES security_events(event_id),
    input_event_reference TEXT NOT NULL,
    score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    model_version TEXT NOT NULL,
    explanation TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    analyzed_at TEXT NOT NULL,
    is_ai_generated INTEGER NOT NULL DEFAULT 0,
    ai_provider TEXT,
    provider_status TEXT,
    correlated_event_ids_json TEXT,
    detection_rules_json TEXT,
    mitre_phases_json TEXT
);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    event_id TEXT NOT NULL REFERENCES security_events(event_id) ON DELETE CASCADE,
    alert_id TEXT,
    added_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS incident_timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    title TEXT NOT NULL,
    badge TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_notes (
    note_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS soar_actions (
    action_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    incident_id TEXT,
    alert_id TEXT,
    risk TEXT NOT NULL CHECK (risk IN ('HIGH', 'MEDIUM', 'LOW')),
    execution_mode TEXT NOT NULL DEFAULT 'dry_run',
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED_DRY_RUN', 'EXECUTED', 'REJECTED')),
    requested_by TEXT NOT NULL,
    reviewed_by TEXT,
    review_note TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'QUEUED', 'FLAGGED')),
    details_json TEXT,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    display_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS ml_models (
    model_version TEXT PRIMARY KEY,
    artifact_path TEXT NOT NULL,
    training_samples INTEGER NOT NULL,
    metrics_json TEXT NOT NULL,
    trained_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS incident_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    change_reason TEXT NOT NULL
);
"""

ADDITIVE_MIGRATIONS: list[tuple[str, str, str]] = [
    ("incident_events", "added_at", "TEXT"),
    ("alerts", "host", "TEXT"),
    ("alerts", "source_tool", "TEXT"),
    ("alerts", "event_type", "TEXT"),
    ("alerts", "raw_reference", "TEXT"),
    ("alerts", "anomaly_score", "INTEGER"),
    ("alerts", "model_version", "TEXT"),
    ("alerts", "investigation_status", "TEXT"),
    ("alerts", "ai_explanation", "TEXT"),
    ("alerts", "recommended_steps_json", "TEXT"),
    ("alerts", "detection_rules_json", "TEXT"),
    ("alerts", "updated_at", "TEXT"),
    ("incidents", "host", "TEXT"),
    ("incidents", "assignee", "TEXT"),
    ("incidents", "linked_event_id", "TEXT"),
    ("incidents", "linked_alert_id", "TEXT"),
    ("incidents", "tactics_json", "TEXT"),
    ("incidents", "recommendation", "TEXT"),
    ("incidents", "investigation_status", "TEXT"),
    ("incidents", "anomaly_score", "INTEGER"),
    ("event_analyses", "is_ai_generated", "INTEGER NOT NULL DEFAULT 0"),
    ("event_analyses", "ai_provider", "TEXT"),
    ("event_analyses", "provider_status", "TEXT"),
    ("event_analyses", "correlated_event_ids_json", "TEXT"),
    ("event_analyses", "detection_rules_json", "TEXT"),
    ("event_analyses", "mitre_phases_json", "TEXT"),
]


def database_path() -> Path:
    configured_path = os.environ.get("TRAILGUARD_DB_PATH")
    if configured_path:
        return Path(configured_path).expanduser()

    database_url = os.environ.get("DATABASE_URL", "").strip()
    if database_url.startswith("sqlite:///"):
        raw = database_url[len("sqlite:///") :]
        return Path(raw).expanduser()
    return DEFAULT_DATABASE_PATH


def connect_database() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def database_connection() -> Iterator[sqlite3.Connection]:
    connection = connect_database()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _apply_additive_migrations(connection: sqlite3.Connection) -> None:
    existing_by_table: dict[str, set[str]] = {}
    for table, column, col_def in ADDITIVE_MIGRATIONS:
        if table not in existing_by_table:
            rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
            existing_by_table[table] = {str(r["name"]) for r in rows}
        if column not in existing_by_table[table]:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")
            existing_by_table[table].add(column)


def initialize_database() -> None:
    with database_connection() as connection:
        connection.executescript(SCHEMA)
        _apply_additive_migrations(connection)
        event_columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(security_events)").fetchall()
        }
        if not {"description", "raw_reference"}.issubset(event_columns):
            return
        synthetic_event_ids = [
            str(row["event_id"])
            for row in connection.execute(
                """
                SELECT event_id
                FROM security_events
                WHERE description LIKE 'SYNTHETIC SAMPLE ONLY%'
                  AND raw_reference LIKE 'sample:%'
                """
            ).fetchall()
        ]
        if synthetic_event_ids:
            placeholders = ",".join("?" for _ in synthetic_event_ids)
            connection.execute(
                f"DELETE FROM alerts WHERE event_id IN ({placeholders}) "
                "AND description LIKE 'SYNTHETIC SAMPLE ONLY%'",
                synthetic_event_ids,
            )
            deletable_event_ids = [
                str(row["event_id"])
                for row in connection.execute(
                    f"""
                    SELECT event_id
                    FROM security_events
                    WHERE event_id IN ({placeholders})
                      AND NOT EXISTS (
                          SELECT 1 FROM alerts
                          WHERE alerts.event_id = security_events.event_id
                      )
                    """,
                    synthetic_event_ids,
                ).fetchall()
            ]
            if not deletable_event_ids:
                return
            deletable_placeholders = ",".join("?" for _ in deletable_event_ids)
            connection.execute(
                f"DELETE FROM event_analyses WHERE event_id IN ({deletable_placeholders})",
                deletable_event_ids,
            )
            connection.execute(
                f"DELETE FROM security_events WHERE event_id IN ({deletable_placeholders})",
                deletable_event_ids,
            )
