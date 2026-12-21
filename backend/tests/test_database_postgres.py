import os
import sqlite3
import unittest
from types import SimpleNamespace

from backend.app.database import (
    SCHEMA_STATEMENTS,
    CompatRow,
    PostgresConnectionAdapter,
    _translate_qmark_to_pyformat,
    configured_postgres_url,
    database_backend_name,
    is_postgres_configured,
    is_unique_violation,
)


class _FakePgCursor:
    def __init__(self, log: list[tuple[str, object]], rows: list[tuple[object, ...]] | None = None, columns: list[str] | None = None) -> None:
        self._log = log
        self._rows = list(rows or [])
        self._columns = columns
        self.description = [SimpleNamespace(name=c) for c in columns] if columns is not None else None
        self.rowcount = len(self._rows) if rows is not None else 1
        self.closed = False
        self._row_factory = None

    def execute(self, sql: str, params: object = None) -> None:
        self._log.append((sql, params))

    def executemany(self, sql: str, seq: list[tuple[object, ...]]) -> None:
        self._log.append((sql, seq))
        self.rowcount = len(seq)

    def fetchone(self) -> object:
        if not self._rows:
            return None
        row = self._rows.pop(0)
        return self._row_factory(self)(row) if self._row_factory else row

    def fetchall(self) -> list[object]:
        rows = list(self._rows)
        self._rows.clear()
        if self._row_factory:
            factory = self._row_factory(self)
            return [factory(r) for r in rows]
        return rows

    def close(self) -> None:
        self.closed = True


class _FakePgConnection:
    def __init__(self, next_rows: list[tuple[object, ...]] | None = None, next_columns: list[str] | None = None) -> None:
        self.log: list[tuple[str, object]] = []
        self.cursors: list[_FakePgCursor] = []
        self._next_rows = next_rows
        self._next_columns = next_columns
        self.committed = False
        self.rolled_back = False
        self.closed = False

    def cursor(self, row_factory: object = None) -> _FakePgCursor:
        cur = _FakePgCursor(self.log, rows=self._next_rows, columns=self._next_columns)
        cur._row_factory = row_factory  # type: ignore[assignment]
        self.cursors.append(cur)
        return cur

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True

    def close(self) -> None:
        self.closed = True


class DatabasePostgresCompatibilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_db_url = os.environ.get("DATABASE_URL")
        self._prev_db_path = os.environ.get("TRAILGUARD_DB_PATH")

    def tearDown(self) -> None:
        if self._prev_db_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = self._prev_db_url

        if self._prev_db_path is None:
            os.environ.pop("TRAILGUARD_DB_PATH", None)
        else:
            os.environ["TRAILGUARD_DB_PATH"] = self._prev_db_path

    def test_translate_qmark_to_pyformat(self) -> None:
        sql = (
            "DELETE FROM alerts WHERE event_id IN (?, ?) "
            "AND description LIKE 'SYNTHETIC SAMPLE ONLY%' "
            "AND note <> 'what? really?''s 100%'"
        )
        translated = _translate_qmark_to_pyformat(sql)
        self.assertEqual(
            translated,
            "DELETE FROM alerts WHERE event_id IN (%s, %s) "
            "AND description LIKE 'SYNTHETIC SAMPLE ONLY%%' "
            "AND note <> 'what? really?''s 100%%'",
        )

        commented = "SELECT * FROM alerts -- ignore ? and %\n/* block ? % */ WHERE id = ?"
        self.assertEqual(
            _translate_qmark_to_pyformat(commented),
            "SELECT * FROM alerts -- ignore ? and %%\n/* block ? %% */ WHERE id = %s",
        )

    def test_compat_row_matches_sqlite_row_interface(self) -> None:
        row = CompatRow(["alert_id", "severity", "count"], ["AL-1", "high", 42])
        self.assertEqual(row["alert_id"], "AL-1")
        self.assertEqual(row["severity"], "high")
        self.assertEqual(row[0], "AL-1")
        self.assertEqual(row[2], 42)
        self.assertEqual(row[-1], 42)
        self.assertEqual(len(row), 3)
        self.assertIn("severity", row)
        self.assertEqual(row.keys(), ("alert_id", "severity", "count"))
        self.assertEqual(list(row), ["AL-1", "high", 42])
        self.assertEqual(dict(row), {"alert_id": "AL-1", "severity": "high", "count": 42})

    def test_postgres_url_takes_priority_over_sqlite_path(self) -> None:
        os.environ["TRAILGUARD_DB_PATH"] = "/tmp/trailguard.db"
        os.environ["DATABASE_URL"] = "postgres://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
        self.assertTrue(is_postgres_configured())
        self.assertEqual(database_backend_name(), "postgresql")
        self.assertTrue(configured_postgres_url() is not None)
        self.assertTrue(configured_postgres_url().startswith("postgresql://"))  # type: ignore[union-attr]

        os.environ.pop("DATABASE_URL", None)
        self.assertFalse(is_postgres_configured())
        self.assertEqual(database_backend_name(), "sqlite")

    def test_is_unique_violation_handles_sqlite_and_postgres(self) -> None:
        sqlite_err = sqlite3.IntegrityError("UNIQUE constraint failed: security_events.event_id")
        self.assertTrue(is_unique_violation(sqlite_err))
        self.assertTrue(is_unique_violation(sqlite_err, "security_events.event_id"))
        self.assertFalse(is_unique_violation(sqlite_err, "users.username"))

        pg_err = Exception(
            'duplicate key value violates unique constraint "security_events_pkey"\n'
            "DETAIL:  Key (event_id)=(EVT-1) already exists."
        )
        pg_err.sqlstate = "23505"  # type: ignore[attr-defined]
        pg_err.diag = SimpleNamespace(table_name="security_events", constraint_name="security_events_pkey")  # type: ignore[attr-defined]
        self.assertTrue(is_unique_violation(pg_err))
        self.assertTrue(is_unique_violation(pg_err, "security_events.event_id"))
        self.assertFalse(is_unique_violation(pg_err, "users.username"))

        fk_err = Exception("insert or update on table violates foreign key constraint")
        fk_err.sqlstate = "23503"  # type: ignore[attr-defined]
        self.assertFalse(is_unique_violation(fk_err))

    def test_postgres_adapter_select_and_dml_cursor_lifecycle(self) -> None:
        select_conn = _FakePgConnection(next_rows=[("AL-9", "critical")], next_columns=["alert_id", "severity"])
        adapter = PostgresConnectionAdapter(select_conn)
        row = adapter.execute("SELECT alert_id, severity FROM alerts WHERE alert_id = ?", ("AL-9",)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(dict(row), {"alert_id": "AL-9", "severity": "critical"})  # type: ignore[arg-type]
        self.assertEqual(select_conn.log[0][0], "SELECT alert_id, severity FROM alerts WHERE alert_id = %s")
        self.assertEqual(select_conn.log[0][1], ("AL-9",))
        self.assertTrue(select_conn.cursors[0].closed)

        dml_conn = _FakePgConnection(next_rows=None, next_columns=None)
        dml_adapter = PostgresConnectionAdapter(dml_conn)
        cursor = dml_adapter.execute("INSERT INTO alerts (alert_id) VALUES (?)", ("AL-10",))
        self.assertTrue(dml_conn.cursors[0].closed)
        self.assertEqual(cursor.rowcount, 1)

    def test_postgres_schema_statements_are_valid_ddl(self) -> None:
        pg_ddl = "\n".join(stmt.format(AUTO_PK="SERIAL PRIMARY KEY") for stmt in SCHEMA_STATEMENTS)
        self.assertNotIn("AUTOINCREMENT", pg_ddl.upper())
        self.assertNotIn("PRAGMA", pg_ddl.upper())
        self.assertIn("SERIAL PRIMARY KEY", pg_ddl)

    def test_sqlite_initialize_and_on_conflict_queries(self) -> None:
        import tempfile
        from backend.app.database import database_connection, initialize_database

        os.environ.pop("DATABASE_URL", None)
        with tempfile.TemporaryDirectory() as tmpdir:
            os.environ["TRAILGUARD_DB_PATH"] = os.path.join(tmpdir, "test.db")
            initialize_database()
            initialize_database()  # idempotent re-run
            with database_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO users (user_id, username, password_hash, role, display_name, created_at, is_active)
                    VALUES (?, ?, ?, 'admin', 'SOC Admin', ?, 1)
                    ON CONFLICT (username) DO NOTHING
                    """,
                    ("USR-1", "admin", "hash1", "2026-01-01T00:00:00Z"),
                )
                conn.execute(
                    """
                    INSERT INTO users (user_id, username, password_hash, role, display_name, created_at, is_active)
                    VALUES (?, ?, ?, 'admin', 'SOC Admin', ?, 1)
                    ON CONFLICT (username) DO NOTHING
                    """,
                    ("USR-2", "admin", "hash2", "2026-01-01T00:00:00Z"),
                )
                count = conn.execute("SELECT COUNT(*) FROM users WHERE username = ?", ("admin",)).fetchone()[0]
                self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
