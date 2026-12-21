from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence
from urllib.parse import parse_qs, urlparse

try:
    import psycopg
except ImportError:  # pragma: no cover - sqlite-only local environments
    psycopg = None  # type: ignore[assignment]

DEFAULT_DATABASE_PATH = Path(__file__).resolve().parents[1] / "data" / "trailguard.db"

DB_INTEGRITY_ERRORS: tuple[type[BaseException], ...] = (
    (sqlite3.IntegrityError, psycopg.IntegrityError)
    if psycopg is not None
    else (sqlite3.IntegrityError,)
)

SCHEMA_STATEMENTS: list[str] = [
    """
    CREATE TABLE IF NOT EXISTS security_events (
        event_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        host TEXT NOT NULL,
        source_tool TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
        description TEXT NOT NULL,
        raw_reference TEXT NOT NULL
    )
    """,
    """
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
    )
    """,
    """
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
    )
    """,
    """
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_events (
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
        event_id TEXT NOT NULL REFERENCES security_events(event_id) ON DELETE CASCADE,
        alert_id TEXT,
        added_at TEXT NOT NULL,
        PRIMARY KEY (incident_id, event_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_timeline (
        id {AUTO_PK},
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
        timestamp TEXT NOT NULL,
        title TEXT NOT NULL,
        badge TEXT NOT NULL,
        severity TEXT NOT NULL,
        description TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_notes (
        note_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        audit_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'QUEUED', 'FLAGGED')),
        details_json TEXT,
        entry_hash TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
        display_name TEXT NOT NULL,
        created_at TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ml_models (
        model_version TEXT PRIMARY KEY,
        artifact_path TEXT NOT NULL,
        training_samples INTEGER NOT NULL,
        metrics_json TEXT NOT NULL,
        trained_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_alerts (
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
        PRIMARY KEY (incident_id, alert_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_history (
        history_id {AUTO_PK},
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
        previous_status TEXT,
        new_status TEXT NOT NULL,
        changed_at TEXT NOT NULL,
        change_reason TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS restricted_folders (
        folder_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        folder_path TEXT NOT NULL,
        description TEXT,
        password_hash TEXT NOT NULL,
        write_password_hash TEXT,
        severity_on_fail TEXT NOT NULL DEFAULT 'high' CHECK (severity_on_fail IN ('medium', 'high', 'critical')),
        notify_phone INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS restricted_folder_history (
        access_id TEXT PRIMARY KEY,
        folder_id TEXT NOT NULL REFERENCES restricted_folders(folder_id) ON DELETE CASCADE,
        folder_name TEXT NOT NULL,
        actor TEXT NOT NULL,
        source_ip TEXT,
        outcome TEXT NOT NULL CHECK (outcome IN ('GRANTED', 'DENIED')),
        alert_id TEXT,
        notification_summary TEXT,
        accessed_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC, alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_updated_at ON incidents (updated_at DESC, incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events (timestamp DESC)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC)",
    "CREATE INDEX IF NOT EXISTS idx_restricted_folder_history_time ON restricted_folder_history (accessed_at DESC)",
]

SCHEMA = ";\n".join(
    stmt.format(AUTO_PK="INTEGER PRIMARY KEY AUTOINCREMENT") for stmt in SCHEMA_STATEMENTS
) + ";\n"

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
    ("restricted_folders", "write_password_hash", "TEXT"),
]


class CompatRow:
    """Row wrapper matching sqlite3.Row semantics (dict(row), row['col'], row[0])."""

    __slots__ = ("_columns", "_values", "_by_name")

    def __init__(self, columns: Sequence[str], values: Sequence[Any]) -> None:
        self._columns = tuple(columns)
        self._values = tuple(values)
        self._by_name = dict(zip(self._columns, self._values))

    def __getitem__(self, key: str | int | slice) -> Any:
        if isinstance(key, (int, slice)):
            return self._values[key]
        return self._by_name[key]

    def __contains__(self, key: object) -> bool:
        return key in self._by_name

    def __iter__(self) -> Iterator[Any]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def keys(self) -> tuple[str, ...]:
        return self._columns

    def get(self, key: str, default: Any = None) -> Any:
        return self._by_name.get(key, default)

    def __repr__(self) -> str:
        return f"CompatRow({self._by_name!r})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, CompatRow):
            return self._columns == other._columns and self._values == other._values
        if isinstance(other, tuple):
            return self._values == other
        return NotImplemented


def _compat_row_factory(cursor: Any) -> Any:
    columns = [col.name for col in (cursor.description or ())]

    def make_row(values: Sequence[Any]) -> CompatRow:
        return CompatRow(columns, values)

    return make_row


def _translate_qmark_to_pyformat(sql: str) -> str:
    """Translate SQLite '?' placeholders to psycopg '%s' while escaping literal '%'."""
    out: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "%":
                out.append("%%")
            else:
                out.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                out.append("*/")
                in_block_comment = False
                i += 2
                continue
            out.append("%%" if ch == "%" else ch)
            i += 1
            continue

        if in_single:
            if ch == "'" and nxt == "'":
                out.append("''")
                i += 2
                continue
            if ch == "'":
                in_single = False
                out.append("'")
            elif ch == "%":
                out.append("%%")
            else:
                out.append(ch)
            i += 1
            continue

        if in_double:
            if ch == '"' and nxt == '"':
                out.append('""')
                i += 2
                continue
            if ch == '"':
                in_double = False
                out.append('"')
            elif ch == "%":
                out.append("%%")
            else:
                out.append(ch)
            i += 1
            continue

        if ch == "-" and nxt == "-":
            in_line_comment = True
            out.append("--")
            i += 2
            continue

        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("/*")
            i += 2
            continue

        if ch == "'":
            in_single = True
            out.append("'")
            i += 1
            continue

        if ch == '"':
            in_double = True
            out.append('"')
            i += 1
            continue

        if ch == "?":
            out.append("%s")
        elif ch == "%":
            out.append("%%")
        else:
            out.append(ch)
        i += 1

    return "".join(out)


class PostgresCursorAdapter:
    """Thin cursor wrapper exposing fetchone/fetchall over psycopg cursors."""

    def __init__(self, cursor: Any | None, rowcount: int = -1) -> None:
        self._cursor = cursor
        self._rowcount = rowcount

    def fetchone(self) -> CompatRow | None:
        if self._cursor is None:
            return None
        try:
            return self._cursor.fetchone()
        finally:
            self._cursor.close()
            self._cursor = None

    def fetchall(self) -> list[CompatRow]:
        if self._cursor is None:
            return []
        try:
            return list(self._cursor.fetchall())
        finally:
            self._cursor.close()
            self._cursor = None

    @property
    def rowcount(self) -> int:
        if self._cursor is not None:
            return int(self._cursor.rowcount)
        return self._rowcount

    def close(self) -> None:
        if self._cursor is not None:
            self._cursor.close()
            self._cursor = None


class PostgresConnectionAdapter:
    """SQLite-compatible connection adapter backed by PostgreSQL (Neon/psycopg3)."""

    is_postgres = True

    def __init__(self, raw_connection: Any) -> None:
        self._conn = raw_connection

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> PostgresCursorAdapter:
        cursor = self._conn.cursor(row_factory=_compat_row_factory)
        try:
            if params is None:
                cursor.execute(sql)
            else:
                cursor.execute(_translate_qmark_to_pyformat(sql), tuple(params))
        except Exception:
            cursor.close()
            raise
        if cursor.description is None:
            rowcount = int(cursor.rowcount)
            cursor.close()
            return PostgresCursorAdapter(None, rowcount=rowcount)
        return PostgresCursorAdapter(cursor)

    def executemany(self, sql: str, seq_of_params: Iterable[Sequence[Any]]) -> PostgresCursorAdapter:
        cursor = self._conn.cursor(row_factory=_compat_row_factory)
        try:
            cursor.executemany(
                _translate_qmark_to_pyformat(sql),
                [tuple(item) for item in seq_of_params],
            )
            rowcount = int(cursor.rowcount)
        finally:
            cursor.close()
        return PostgresCursorAdapter(None, rowcount=rowcount)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def configured_postgres_url() -> str | None:
    """Return normalized PostgreSQL URL when DATABASE_URL points to Postgres/Neon."""
    raw_url = os.environ.get("DATABASE_URL", "").strip()
    if not raw_url:
        return None
    if raw_url.startswith("postgres://"):
        return "postgresql://" + raw_url[len("postgres://") :]
    if raw_url.startswith("postgresql://"):
        return raw_url
    return None


def is_postgres_configured() -> bool:
    return configured_postgres_url() is not None


def database_backend_name() -> str:
    return "postgresql" if is_postgres_configured() else "sqlite"


def is_unique_violation(exc: BaseException, target: str | None = None) -> bool:
    """Check whether an integrity exception represents a unique constraint violation."""
    message = str(exc)
    sqlstate = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    is_pg_unique = sqlstate == "23505" or "duplicate key value violates unique constraint" in message.lower()
    is_sqlite_unique = "UNIQUE constraint failed" in message

    if not (is_pg_unique or is_sqlite_unique):
        return False

    if not target:
        return True

    if target in message:
        return True

    if is_pg_unique:
        parts = [part.strip() for part in target.split(".") if part.strip()]
        diag = getattr(exc, "diag", None)
        diag_table = getattr(diag, "table_name", None) or ""
        diag_constraint = getattr(diag, "constraint_name", None) or ""
        lower_msg = message.lower()
        return any(
            part.lower() in lower_msg
            or part.lower() == diag_table.lower()
            or part.lower() in diag_constraint.lower()
            for part in parts
        )

    return False


def database_path() -> Path:
    configured_path = os.environ.get("TRAILGUARD_DB_PATH")
    if configured_path:
        return Path(configured_path).expanduser()

    database_url = os.environ.get("DATABASE_URL", "").strip()
    if database_url.startswith("sqlite:///"):
        raw = database_url[len("sqlite:///") :]
        return Path(raw).expanduser()
    return DEFAULT_DATABASE_PATH


def _connect_postgres(url: str) -> PostgresConnectionAdapter:
    if psycopg is None:
        raise RuntimeError(
            "PostgreSQL DATABASE_URL is configured, but 'psycopg' is not installed. "
            "Install dependencies with: pip install -r backend/requirements.txt"
        )

    parsed = urlparse(url)
    query_params = parse_qs(parsed.query)
    connect_kwargs: dict[str, Any] = {
        "connect_timeout": 15,
        "prepare_threshold": None,
    }
    host = (parsed.hostname or "").lower()
    if "sslmode" not in query_params and host not in {"localhost", "127.0.0.1", "::1"}:
        connect_kwargs["sslmode"] = "require"

    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            raw_conn = psycopg.connect(url, **connect_kwargs)
            return PostgresConnectionAdapter(raw_conn)
        except Exception as exc:
            last_exc = exc
            if attempt == 0:
                time.sleep(0.5)
    assert last_exc is not None
    raise last_exc


def connect_database() -> sqlite3.Connection | PostgresConnectionAdapter:
    postgres_url = configured_postgres_url()
    if postgres_url:
        return _connect_postgres(postgres_url)

    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def database_connection() -> Iterator[Any]:
    connection = connect_database()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _table_columns(connection: Any, table: str) -> set[str]:
    if getattr(connection, "is_postgres", False):
        rows = connection.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = ?
            """,
            (table,),
        ).fetchall()
        return {str(row["column_name"]) for row in rows}
    rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(row["name"]) for row in rows}


def _apply_additive_migrations(connection: Any) -> None:
    is_pg = bool(getattr(connection, "is_postgres", False))
    existing_by_table: dict[str, set[str]] = {}
    for table, column, col_def in ADDITIVE_MIGRATIONS:
        if table not in existing_by_table:
            existing_by_table[table] = _table_columns(connection, table)
        if column not in existing_by_table[table]:
            if is_pg:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {col_def}")
            else:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")
            existing_by_table[table].add(column)


def initialize_database() -> None:
    with database_connection() as connection:
        if getattr(connection, "is_postgres", False):
            for statement in SCHEMA_STATEMENTS:
                connection.execute(statement.format(AUTO_PK="SERIAL PRIMARY KEY"))
        else:
            connection.executescript(SCHEMA)

        _apply_additive_migrations(connection)
        event_columns = _table_columns(connection, "security_events")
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
