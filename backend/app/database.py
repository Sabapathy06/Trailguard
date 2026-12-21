import os
import sqlite3
import time
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

try:
    import psycopg
    from psycopg import errors as psycopg_errors
except ImportError:  # pragma: no cover - optional when psycopg is not installed locally
    psycopg = None  # type: ignore[assignment]
    psycopg_errors = None  # type: ignore[assignment]

DEFAULT_DATABASE_PATH = Path(__file__).resolve().parents[1] / "data" / "trailguard.db"

DB_INTEGRITY_ERRORS: tuple[type[BaseException], ...] = (
    (sqlite3.IntegrityError, psycopg_errors.IntegrityError)
    if psycopg_errors is not None
    else (sqlite3.IntegrityError,)
)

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
    mitre_phases_json TEXT,
    analysis_confidence INTEGER,
    evidence_claims_json TEXT,
    prompt_injection_detected INTEGER NOT NULL DEFAULT 0,
    prompt_injection_signals_json TEXT,
    uncertain_flags_json TEXT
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
    action_kind TEXT,
    execution_detail TEXT,
    rollback_payload_json TEXT,
    rolled_back_at TEXT,
    rolled_back_by TEXT,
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

CREATE TABLE IF NOT EXISTS auto_response_actions (
    auto_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    incident_id TEXT,
    alert_id TEXT,
    tier TEXT NOT NULL DEFAULT 'TIER_1_AUTO',
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'EXECUTED',
    executed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_watchlists (
    host TEXT PRIMARY KEY,
    logging_level TEXT NOT NULL DEFAULT 'NORMAL',
    watch_status TEXT NOT NULL DEFAULT 'ACTIVE',
    tags_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    metrics_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_heartbeats (
    host TEXT PRIMARY KEY,
    agent_id TEXT,
    wazuh_status TEXT NOT NULL DEFAULT 'unknown',
    suricata_status TEXT NOT NULL DEFAULT 'unknown',
    forwarder_status TEXT NOT NULL DEFAULT 'unknown',
    wifi_ip TEXT,
    os_version TEXT,
    last_seen_at TEXT NOT NULL,
    expected_interval_seconds INTEGER NOT NULL DEFAULT 60,
    alerted_offline INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_captures (
    capture_id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    extension TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    magic_header TEXT,
    detected_type TEXT NOT NULL,
    entropy REAL NOT NULL DEFAULT 0.0,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('clean', 'suspicious', 'malicious')),
    findings_json TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 0,
    quarantine_path TEXT,
    captured_by TEXT,
    captured_at TEXT NOT NULL,
    event_id TEXT,
    alert_id TEXT
);
"""

SCHEMA_INDEXES: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "security_events",
        ("timestamp",),
        "CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events (timestamp DESC)",
    ),
    (
        "security_events",
        ("host", "timestamp"),
        "CREATE INDEX IF NOT EXISTS idx_security_events_host_timestamp ON security_events (host, timestamp DESC)",
    ),
    (
        "alerts",
        ("created_at",),
        "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC)",
    ),
    (
        "alerts",
        ("severity",),
        "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity)",
    ),
    (
        "incidents",
        ("created_at",),
        "CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at DESC)",
    ),
    (
        "incidents",
        ("host", "status"),
        "CREATE INDEX IF NOT EXISTS idx_incidents_host_status ON incidents (host, status)",
    ),
    (
        "audit_logs",
        ("timestamp", "audit_id"),
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC, audit_id DESC)",
    ),
)

POSTGRES_SCHEMA = SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")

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
    ("event_analyses", "analysis_confidence", "INTEGER"),
    ("event_analyses", "evidence_claims_json", "TEXT"),
    ("event_analyses", "prompt_injection_detected", "INTEGER NOT NULL DEFAULT 0"),
    ("event_analyses", "prompt_injection_signals_json", "TEXT"),
    ("event_analyses", "uncertain_flags_json", "TEXT"),
    ("soar_actions", "action_kind", "TEXT"),
    ("soar_actions", "execution_detail", "TEXT"),
    ("soar_actions", "rollback_payload_json", "TEXT"),
    ("soar_actions", "rolled_back_at", "TEXT"),
    ("soar_actions", "rolled_back_by", "TEXT"),
]


class CompatRow:
    """sqlite3.Row-compatible mapping/sequence wrapper for PostgreSQL rows."""

    def __init__(self, columns: Sequence[str], values: Sequence[Any]) -> None:
        self._columns = list(columns)
        self._values = list(values)
        self._index = {col: idx for idx, col in enumerate(self._columns)}

    def keys(self) -> list[str]:
        return list(self._columns)

    def __getitem__(self, key: str | int | slice) -> Any:
        if isinstance(key, (int, slice)):
            return self._values[key]
        if key in self._index:
            return self._values[self._index[key]]
        lowered = key.lower()
        for col, idx in self._index.items():
            if col.lower() == lowered:
                return self._values[idx]
        raise KeyError(key)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            lowered = key.lower()
            return key in self._index or any(c.lower() == lowered for c in self._columns)
        return key in self._values

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __eq__(self, other: object) -> bool:
        if isinstance(other, CompatRow):
            return self._columns == other._columns and self._values == other._values
        return NotImplemented

    def __repr__(self) -> str:
        return f"CompatRow({dict(self)!r})"


def translate_sql_for_postgres(sql: str, *, escape_percent: bool = True) -> str:
    """Translate SQLite `?` placeholders to psycopg `%s` while escaping literal `%` safely."""
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]

        # Single-line SQL comment
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i)
            if end == -1:
                out.append(sql[i:])
                break
            out.append(sql[i : end + 1])
            i = end + 1
            continue

        # Block SQL comment
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                out.append(sql[i:])
                break
            out.append(sql[i : end + 2])
            i = end + 2
            continue

        # Single-quoted string literal (preserve `?`, escape `%` when parameterized)
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = sql[i]
                if c == "'" and i + 1 < n and sql[i + 1] == "'":
                    out.append("''")
                    i += 2
                    continue
                if c == "'":
                    out.append(c)
                    i += 1
                    break
                if escape_percent and c == "%":
                    out.append("%%")
                else:
                    out.append(c)
                i += 1
            continue

        # Double-quoted identifier
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = sql[i]
                out.append(c)
                if c == '"' and i + 1 < n and sql[i + 1] == '"':
                    out.append('"')
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue

        if ch == "?":
            out.append("%s")
        elif escape_percent and ch == "%":
            out.append("%%")
        else:
            out.append(ch)
        i += 1

    return "".join(out)


def _split_sql_statements(script: str) -> list[str]:
    statements: list[str] = []
    buf: list[str] = []
    n = len(script)
    i = 0
    while i < n:
        ch = script[i]
        if ch == "-" and i + 1 < n and script[i + 1] == "-":
            end = script.find("\n", i)
            if end == -1:
                buf.append(script[i:])
                break
            buf.append(script[i : end + 1])
            i = end + 1
            continue
        if ch == "/" and i + 1 < n and script[i + 1] == "*":
            end = script.find("*/", i + 2)
            if end == -1:
                buf.append(script[i:])
                break
            buf.append(script[i : end + 2])
            i = end + 2
            continue
        if ch == "'":
            buf.append(ch)
            i += 1
            while i < n:
                c = script[i]
                buf.append(c)
                if c == "'" and i + 1 < n and script[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
            continue
        if ch == '"':
            buf.append(ch)
            i += 1
            while i < n:
                c = script[i]
                buf.append(c)
                if c == '"' and i + 1 < n and script[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf.clear()
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


class PostgresCursorAdapter:
    """Cursor wrapper yielding CompatRow objects like sqlite3.Cursor."""

    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor
        description = getattr(cursor, "description", None) or ()
        self._columns = [
            str(getattr(desc, "name", desc[0] if isinstance(desc, (tuple, list)) else desc))
            for desc in description
        ]

    @property
    def description(self) -> Any:
        return getattr(self._cursor, "description", None)

    @property
    def rowcount(self) -> int:
        return int(getattr(self._cursor, "rowcount", -1))

    def _wrap(self, row: Any) -> CompatRow | None:
        if row is None:
            return None
        if isinstance(row, CompatRow):
            return row
        return CompatRow(self._columns, row)

    def fetchone(self) -> CompatRow | None:
        return self._wrap(self._cursor.fetchone())

    def fetchall(self) -> list[CompatRow]:
        rows = self._cursor.fetchall()
        return [CompatRow(self._columns, row) if not isinstance(row, CompatRow) else row for row in rows]

    def fetchmany(self, size: int | None = None) -> list[CompatRow]:
        rows = self._cursor.fetchmany(size) if size is not None else self._cursor.fetchmany()
        return [CompatRow(self._columns, row) if not isinstance(row, CompatRow) else row for row in rows]

    def __iter__(self) -> Iterator[CompatRow]:
        for row in self._cursor:
            yield CompatRow(self._columns, row) if not isinstance(row, CompatRow) else row

    def close(self) -> None:
        close_fn = getattr(self._cursor, "close", None)
        if callable(close_fn):
            close_fn()


class PostgresConnectionAdapter:
    """sqlite3.Connection-compatible wrapper around a psycopg3 connection."""

    backend = "postgresql"

    def __init__(self, raw_connection: Any) -> None:
        self._conn = raw_connection

    def execute(
        self,
        sql: str,
        parameters: Sequence[Any] | None = None,
    ) -> PostgresCursorAdapter:
        if parameters is not None:
            translated = translate_sql_for_postgres(sql, escape_percent=True)
            params = tuple(parameters) if not isinstance(parameters, (tuple, list)) else parameters
            cursor = self._conn.execute(translated, params)
        else:
            translated = translate_sql_for_postgres(sql, escape_percent=False)
            cursor = self._conn.execute(translated)
        return PostgresCursorAdapter(cursor)

    def executemany(
        self,
        sql: str,
        seq_of_parameters: Iterable[Sequence[Any]],
    ) -> PostgresCursorAdapter:
        translated = translate_sql_for_postgres(sql, escape_percent=True)
        cursor = self._conn.cursor()
        cursor.executemany(translated, list(seq_of_parameters))
        return PostgresCursorAdapter(cursor)

    def executescript(self, script: str) -> None:
        for statement in _split_sql_statements(script):
            self.execute(statement)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "PostgresConnectionAdapter":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()


def database_url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def is_postgres_url(url: str | None = None) -> bool:
    candidate = (database_url() if url is None else url).strip().lower()
    return candidate.startswith("postgresql://") or candidate.startswith("postgres://")


def database_backend_name() -> str:
    return "postgresql" if is_postgres_url() else "sqlite"


def database_path() -> Path:
    configured_path = os.environ.get("TRAILGUARD_DB_PATH")
    if configured_path:
        return Path(configured_path).expanduser()

    url = database_url()
    if url.startswith("sqlite:///"):
        raw = url[len("sqlite:///") :]
        return Path(raw).expanduser()
    return DEFAULT_DATABASE_PATH


def is_unique_violation(exc: BaseException, constraint_hint: str | None = None) -> bool:
    sqlstate = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    if sqlstate == "23505" or type(exc).__name__ == "UniqueViolation":
        if constraint_hint is None:
            return True
        diag = getattr(exc, "diag", None)
        constraint_name = getattr(diag, "constraint_name", None) or ""
        msg = str(exc).lower()
        hint = constraint_hint.lower()
        return hint in msg or hint in constraint_name.lower() or "pkey" in constraint_name.lower()

    msg = str(exc)
    if "UNIQUE constraint failed" in msg:
        return constraint_hint is None or constraint_hint in msg
    if "duplicate key value violates unique constraint" in msg.lower():
        return constraint_hint is None or constraint_hint.lower() in msg.lower()
    return False


def _postgres_connect_kwargs(url: str) -> dict[str, Any]:
    parsed = urlparse(url)
    query_keys = {k.lower() for k in parse_qs(parsed.query)}
    host = (parsed.hostname or "").strip().lower()
    is_local = host in {"", "localhost", "127.0.0.1", "::1"} or host.startswith("/")
    kwargs: dict[str, Any] = {
        "connect_timeout": 15,
        "prepare_threshold": None,
    }
    if not is_local and "sslmode" not in query_keys:
        kwargs["sslmode"] = "require"
    return kwargs


def _connect_postgres(
    url: str,
    *,
    max_attempts: int = 3,
    retry_delay_seconds: float = 0.75,
) -> PostgresConnectionAdapter:
    if psycopg is None:
        raise RuntimeError(
            "PostgreSQL DATABASE_URL is configured, but psycopg is not installed."
        )
    conn_url = (
        f"postgresql://{url[len('postgres://'):]}"
        if url.lower().startswith("postgres://")
        else url
    )
    kwargs = _postgres_connect_kwargs(conn_url)
    retryable: tuple[type[BaseException], ...] = (OSError,)
    operational_err = getattr(psycopg, "OperationalError", None)
    if isinstance(operational_err, type) and issubclass(operational_err, BaseException):
        retryable = (operational_err, OSError)

    last_exc: BaseException | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            raw_conn = psycopg.connect(conn_url, **kwargs)
            return PostgresConnectionAdapter(raw_conn)
        except retryable as exc:
            last_exc = exc
            if attempt >= max_attempts:
                raise
            time.sleep(retry_delay_seconds * attempt)
    assert last_exc is not None  # pragma: no cover
    raise last_exc


def connect_database() -> sqlite3.Connection | PostgresConnectionAdapter:
    # Check DATABASE_URL (PostgreSQL / Neon) before TRAILGUARD_DB_PATH so hosted Postgres
    # overrides fallback ephemeral SQLite paths such as /tmp/trailguard.db.
    url = database_url()
    if is_postgres_url(url):
        return _connect_postgres(url)

    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def database_connection() -> Iterator[sqlite3.Connection | PostgresConnectionAdapter]:
    connection = connect_database()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _get_table_columns(connection: Any, table: str) -> set[str]:
    if getattr(connection, "backend", "sqlite") == "postgresql":
        rows = connection.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = ?
            """,
            (table,),
        ).fetchall()
        return {str(r["column_name"]) for r in rows}

    rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r["name"]) for r in rows}


def _apply_additive_migrations(connection: Any) -> None:
    is_pg = getattr(connection, "backend", "sqlite") == "postgresql"
    existing_by_table: dict[str, set[str]] = {}
    for table, column, col_def in ADDITIVE_MIGRATIONS:
        if table not in existing_by_table:
            existing_by_table[table] = _get_table_columns(connection, table)
        if column not in existing_by_table[table]:
            if is_pg:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {col_def}"
                )
            else:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")
            existing_by_table[table].add(column)


def initialize_database() -> None:
    with database_connection() as connection:
        is_pg = getattr(connection, "backend", "sqlite") == "postgresql"
        connection.executescript(POSTGRES_SCHEMA if is_pg else SCHEMA)
        _apply_additive_migrations(connection)
        for table, columns, statement in SCHEMA_INDEXES:
            if is_pg or set(columns).issubset(_get_table_columns(connection, table)):
                connection.execute(statement)
        event_columns = _get_table_columns(connection, "security_events")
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
