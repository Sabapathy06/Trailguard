import importlib.util
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from backend.app import database as db


class _FakeOperationalError(Exception):
    pass


class _FakeUniqueViolation(Exception):
    sqlstate = "23505"


class _FakeCursor:
    def __init__(self, rows=None, columns=None, rowcount=1) -> None:
        self._rows = list(rows or [])
        self._pos = 0
        self.description = (
            [SimpleNamespace(name=col) for col in columns] if columns else None
        )
        self.rowcount = rowcount

    def fetchone(self):
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchall(self):
        rest = self._rows[self._pos :]
        self._pos = len(self._rows)
        return rest

    def fetchmany(self, size=None):
        if size is None:
            size = 1
        chunk = self._rows[self._pos : self._pos + size]
        self._pos += len(chunk)
        return chunk

    def __iter__(self):
        return iter(self.fetchall())

    def close(self) -> None:
        pass


class _FakeRawPgConnection:
    def __init__(self) -> None:
        self.executed: list[tuple[str, object]] = []
        self.executed_many: list[tuple[str, list[object]]] = []
        self.committed = 0
        self.rolled_back = 0
        self.closed = False
        self.existing_pg_columns: dict[str, list[str]] = {}

    def execute(self, sql: str, params=None):
        self.executed.append((sql, params))
        if "FROM information_schema.columns" in sql:
            table = params[0] if params else ""
            cols = self.existing_pg_columns.get(table, [])
            return _FakeCursor(rows=[(c,) for c in cols], columns=["column_name"])
        if "FROM security_events" in sql and "SYNTHETIC SAMPLE ONLY" in sql:
            return _FakeCursor(rows=[], columns=["event_id"])
        if sql.strip().upper().startswith("SELECT 1"):
            return _FakeCursor(rows=[(1,)], columns=["?column?"])
        return _FakeCursor()

    def cursor(self):
        parent = self

        class _ManyCursor:
            description = None
            rowcount = 0

            def executemany(self, sql, seq):
                parent.executed_many.append((sql, list(seq)))
                self.rowcount = len(parent.executed_many[-1][1])

            def fetchone(self):
                return None

            def fetchall(self):
                return []

            def fetchmany(self, size=None):
                return []

            def __iter__(self):
                return iter(())

            def close(self):
                pass

        return _ManyCursor()

    def commit(self) -> None:
        self.committed += 1

    def rollback(self) -> None:
        self.rolled_back += 1

    def close(self) -> None:
        self.closed = True


class DatabasePostgresCompatibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prev_db_url = os.environ.get("DATABASE_URL")
        self.prev_db_path = os.environ.get("TRAILGUARD_DB_PATH")

    def tearDown(self) -> None:
        if self.prev_db_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = self.prev_db_url
        if self.prev_db_path is None:
            os.environ.pop("TRAILGUARD_DB_PATH", None)
        else:
            os.environ["TRAILGUARD_DB_PATH"] = self.prev_db_path

    def test_database_url_overrides_trailguard_db_path(self) -> None:
        os.environ["TRAILGUARD_DB_PATH"] = "/tmp/trailguard.db"
        os.environ["DATABASE_URL"] = "postgresql://user:pass@ep-cool-123-pooler.us-east-2.aws.neon.tech/neondb"
        self.assertTrue(db.is_postgres_url())
        self.assertEqual(db.database_backend_name(), "postgresql")

        os.environ["DATABASE_URL"] = "postgres://user:pass@localhost:5432/trailguard"
        self.assertTrue(db.is_postgres_url())
        self.assertEqual(db.database_backend_name(), "postgresql")

        os.environ.pop("DATABASE_URL", None)
        self.assertFalse(db.is_postgres_url())
        self.assertEqual(db.database_backend_name(), "sqlite")
        self.assertEqual(db.database_path(), Path("/tmp/trailguard.db"))

    def test_translate_qmark_to_percent_s_and_escape_percent(self) -> None:
        sql = (
            "SELECT * FROM alerts "
            "WHERE host = ? AND title LIKE '%brute%' AND note = 'why?' "
            "AND severity = ? -- comment ? %\n"
        )
        translated = db.translate_sql_for_postgres(sql)
        self.assertEqual(
            translated,
            "SELECT * FROM alerts "
            "WHERE host = %s AND title LIKE '%%brute%%' AND note = 'why?' "
            "AND severity = %s -- comment ? %\n",
        )

        # Without parameters, literal % is preserved while ? is translated
        no_param_sql = "SELECT event_id FROM security_events WHERE description LIKE 'SYNTHETIC SAMPLE ONLY%'"
        self.assertEqual(
            db.translate_sql_for_postgres(no_param_sql, escape_percent=False),
            no_param_sql,
        )

    def test_postgres_connect_kwargs_for_neon_and_local(self) -> None:
        remote_url = "postgresql://u:p@ep-rough-123-pooler.us-east-1.aws.neon.tech/neondb"
        remote_kwargs = db._postgres_connect_kwargs(remote_url)
        self.assertEqual(remote_kwargs["connect_timeout"], 15)
        self.assertIsNone(remote_kwargs["prepare_threshold"])
        self.assertEqual(remote_kwargs["sslmode"], "require")

        explicit_ssl = f"{remote_url}?sslmode=verify-full"
        explicit_kwargs = db._postgres_connect_kwargs(explicit_ssl)
        self.assertNotIn("sslmode", explicit_kwargs)

        local_kwargs = db._postgres_connect_kwargs("postgresql://u:p@127.0.0.1:5432/tg")
        self.assertEqual(local_kwargs["connect_timeout"], 15)
        self.assertIsNone(local_kwargs["prepare_threshold"])
        self.assertNotIn("sslmode", local_kwargs)

    def test_compat_row_matches_sqlite_row_access_and_dict_conversion(self) -> None:
        row = db.CompatRow(["event_id", "COUNT(*)", "severity"], ["EVT-1", 4, "high"])
        self.assertEqual(row["event_id"], "EVT-1")
        self.assertEqual(row["SEVERITY"], "high")
        self.assertEqual(row[1], 4)
        self.assertEqual(list(row), ["EVT-1", 4, "high"])
        self.assertEqual(
            dict(row),
            {"event_id": "EVT-1", "COUNT(*)": 4, "severity": "high"},
        )
        with self.assertRaises(KeyError):
            _ = row["missing"]

    def test_postgres_adapter_retry_schema_and_additive_migrations(self) -> None:
        fake_conn = _FakeRawPgConnection()
        fake_conn.existing_pg_columns["alerts"] = ["alert_id", "event_id", "title", "severity", "description", "status", "created_at"]
        fake_conn.existing_pg_columns["incidents"] = ["incident_id", "title", "description", "severity", "status", "created_at", "updated_at"]
        fake_conn.existing_pg_columns["incident_events"] = ["incident_id", "event_id", "alert_id", "added_at"]
        fake_conn.existing_pg_columns["event_analyses"] = ["event_id", "input_event_reference", "score", "severity", "model_version", "explanation", "recommendations_json", "analyzed_at"]
        fake_conn.existing_pg_columns["security_events"] = ["event_id", "timestamp", "host", "source_tool", "event_type", "severity", "description", "raw_reference"]

        attempts = {"count": 0}

        def fake_connect(url, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise _FakeOperationalError("Neon compute waking up")
            self.assertTrue(url.startswith("postgresql://"))
            self.assertEqual(kwargs["connect_timeout"], 15)
            self.assertIsNone(kwargs["prepare_threshold"])
            self.assertEqual(kwargs["sslmode"], "require")
            return fake_conn

        fake_psycopg = SimpleNamespace(
            connect=fake_connect,
            OperationalError=_FakeOperationalError,
        )
        os.environ["DATABASE_URL"] = "postgres://user:pass@ep-test-pooler.us-east-2.aws.neon.tech/neondb"
        os.environ["TRAILGUARD_DB_PATH"] = "/tmp/trailguard.db"

        with patch.object(db, "psycopg", fake_psycopg), patch.object(db.time, "sleep"):
            db.initialize_database()

        self.assertEqual(attempts["count"], 2)
        self.assertEqual(fake_conn.committed, 1)
        self.assertTrue(fake_conn.closed)

        executed_sqls = [sql for sql, _ in fake_conn.executed]
        self.assertTrue(any("SERIAL PRIMARY KEY" in s for s in executed_sqls))
        self.assertFalse(any("AUTOINCREMENT" in s for s in executed_sqls))
        self.assertTrue(any("CREATE INDEX IF NOT EXISTS idx_alerts_created_at" in s for s in executed_sqls))
        self.assertTrue(any("FROM information_schema.columns" in s for s in executed_sqls))
        self.assertTrue(any("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS host TEXT" in s for s in executed_sqls))

    def test_is_unique_violation_supports_sqlite_and_postgres(self) -> None:
        pg_exc = _FakeUniqueViolation('duplicate key value violates unique constraint "security_events_pkey"')
        sqlite_exc = sqlite3.IntegrityError("UNIQUE constraint failed: security_events.event_id")
        other_exc = sqlite3.IntegrityError("FOREIGN KEY constraint failed")

        self.assertTrue(db.is_unique_violation(pg_exc))
        self.assertTrue(db.is_unique_violation(sqlite_exc))
        self.assertFalse(db.is_unique_violation(other_exc))

    def test_sqlite_initialization_and_on_conflict_queries(self) -> None:
        os.environ.pop("DATABASE_URL", None)
        with tempfile.TemporaryDirectory() as tmpdir:
            os.environ["TRAILGUARD_DB_PATH"] = str(Path(tmpdir) / "unit.db")
            db.initialize_database()

            with db.database_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO security_events (
                        event_id, timestamp, host, source_tool, event_type, severity, description, raw_reference
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("EVT-1", "2026-12-14T00:00:00Z", "host-1", "Wazuh", "Auth", "high", "desc", "ref:1"),
                )
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, title, description, severity, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("INC-1", "Title", "Desc", "high", "open", "2026-12-14T00:00:00Z", "2026-12-14T00:00:00Z"),
                )
                # Verify ON CONFLICT DO NOTHING semantics work on SQLite too
                for _ in range(2):
                    conn.execute(
                        """
                        INSERT INTO incident_events (incident_id, event_id, alert_id, added_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT (incident_id, event_id) DO NOTHING
                        """,
                        ("INC-1", "EVT-1", None, "2026-12-14T00:00:00Z"),
                    )
                    conn.execute(
                        """
                        INSERT INTO users (user_id, username, password_hash, role, display_name, created_at, is_active)
                        VALUES (?, ?, ?, 'admin', 'SOC Administrator', ?, 1)
                        ON CONFLICT (username) DO NOTHING
                        """,
                        ("USR-1", "admin", "scrypt$00$00", "2026-12-14T00:00:00Z"),
                    )

                event_count = conn.execute("SELECT COUNT(*) FROM incident_events").fetchone()[0]
                user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                self.assertEqual(event_count, 1)
                self.assertEqual(user_count, 1)

    @unittest.skipUnless(importlib.util.find_spec("fastapi") is not None, "fastapi not installed")
    def test_health_reports_database_backend(self) -> None:
        from fastapi.testclient import TestClient
        from backend.app.main import app

        os.environ.pop("DATABASE_URL", None)
        with tempfile.TemporaryDirectory() as tmpdir:
            os.environ["TRAILGUARD_DB_PATH"] = str(Path(tmpdir) / "health.db")
            with TestClient(app) as client:
                res = client.get("/health")
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.json()["database_backend"], "sqlite")



    def test_postgres_adapter_iteration_and_executemany(self) -> None:
        raw = _FakeRawPgConnection()
        adapter = db.PostgresConnectionAdapter(raw)
        cursor = adapter.execute(
            "SELECT event_id FROM security_events WHERE host = ? AND description LIKE '%brute%'",
            ("DominusVictus",),
        )
        self.assertEqual(
            raw.executed[-1][0],
            "SELECT event_id FROM security_events WHERE host = %s AND description LIKE '%%brute%%'",
        )
        self.assertEqual(raw.executed[-1][1], ("DominusVictus",))
        self.assertEqual(list(cursor), [])

        adapter.executemany(
            "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
            [("INC-1", "ALT-1"), ("INC-1", "ALT-2")],
        )
        self.assertEqual(
            raw.executed_many[-1][0],
            "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s)",
        )
        self.assertEqual(len(raw.executed_many[-1][1]), 2)


if __name__ == "__main__":
    unittest.main()
