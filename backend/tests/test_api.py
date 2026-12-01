import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.database import database_connection
from backend.app.main import app
from backend.app.sample_data import main as seed_sample_data


class TrailGuardApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_database_path = os.environ.get("TRAILGUARD_DB_PATH")
        os.environ["TRAILGUARD_DB_PATH"] = str(Path(self.temp_dir.name) / "test.db")
        self.client_context = TestClient(app)
        self.client = self.client_context.__enter__()

    def tearDown(self) -> None:
        self.client_context.__exit__(None, None, None)
        if self.previous_database_path is None:
            os.environ.pop("TRAILGUARD_DB_PATH", None)
        else:
            os.environ["TRAILGUARD_DB_PATH"] = self.previous_database_path
        self.temp_dir.cleanup()

    @staticmethod
    def sample_event(event_id: str = "TEST-EVT-001") -> dict[str, str]:
        return {
            "event_id": event_id,
            "timestamp": "2026-01-15T10:00:00-05:00",
            "host": "test-host-01",
            "source_tool": "Wazuh",
            "event_type": "Test authentication event",
            "severity": "high",
            "description": "Test event; no security activity was performed.",
            "raw_reference": "test:reference-001",
        }

    def test_health_and_empty_collections(self) -> None:
        self.assertEqual(self.client.get("/health").json()["status"], "ok")
        self.assertEqual(self.client.get("/api/alerts").json(), [])
        self.assertEqual(self.client.get("/api/incidents").json(), [])

    def test_render_frontend_origin_is_allowed_by_cors(self) -> None:
        response = self.client.get(
            "/health",
            headers={"Origin": "https://trailguard-frontend.onrender.com"},
        )

        self.assertEqual(
            response.headers["access-control-allow-origin"],
            "https://trailguard-frontend.onrender.com",
        )

    def test_ingest_validation_and_duplicate_handling(self) -> None:
        response = self.client.post("/api/events/ingest", json=self.sample_event())
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["timestamp"], "2026-01-15T15:00:00Z")

        duplicate = self.client.post("/api/events/ingest", json=self.sample_event())
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(duplicate.json()["error"]["code"], "duplicate_event")

        invalid_event = self.sample_event("TEST-EVT-INVALID")
        invalid_event["severity"] = "urgent"
        invalid_event["timestamp"] = "2026-01-15T10:00:00"
        invalid = self.client.post("/api/events/ingest", json=invalid_event)
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(invalid.json()["error"]["code"], "validation_error")

    def test_ingest_rejects_unsupported_source_tool(self) -> None:
        event = self.sample_event("TEST-EVT-UNSUPPORTED-SOURCE")
        event["source_tool"] = "TrailGuard Sample Generator"

        response = self.client.post("/api/events/ingest", json=event)

        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["error"]["code"], "validation_error")

    def test_persistence_lists_and_metrics(self) -> None:
        self.client.post("/api/events/ingest", json=self.sample_event())
        with database_connection() as connection:
            connection.execute(
                """
                INSERT INTO alerts (
                    alert_id, event_id, title, severity, description, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "TEST-ALT-001",
                    "TEST-EVT-001",
                    "Test alert",
                    "high",
                    "Synthetic API test alert.",
                    "open",
                    "2026-01-15T15:01:00Z",
                ),
            )
            connection.execute(
                """
                INSERT INTO incidents (
                    incident_id, title, description, severity, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "TEST-INC-001",
                    "Test incident",
                    "Synthetic API test incident.",
                    "medium",
                    "investigating",
                    "2026-01-15T15:02:00Z",
                    "2026-01-15T15:02:00Z",
                ),
            )

        self.client.close()
        self.client = TestClient(app)

        alerts = self.client.get("/api/alerts").json()
        incidents = self.client.get("/api/incidents").json()
        metrics = self.client.get("/api/metrics").json()
        self.assertEqual(alerts[0]["alert_id"], "TEST-ALT-001")
        self.assertFalse(alerts[0]["isSimulated"])
        self.assertEqual(incidents[0]["incident_id"], "TEST-INC-001")
        self.assertEqual(metrics["total_events"], 1)
        self.assertEqual(metrics["total_alerts"], 1)
        self.assertEqual(metrics["high_alerts"], 1)
        self.assertEqual(metrics["active_incidents"], 1)
        self.assertEqual(metrics["resolved_incidents"], 0)

    def test_sample_data_is_labeled_and_idempotent(self) -> None:
        with redirect_stdout(StringIO()):
            seed_sample_data()
            seed_sample_data()

        with database_connection() as connection:
            rows = connection.execute(
                "SELECT description, raw_reference, source_tool, timestamp "
                "FROM security_events ORDER BY event_id"
            ).fetchall()
            alerts = connection.execute(
                "SELECT description, created_at FROM alerts ORDER BY alert_id"
            ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all("SYNTHETIC SAMPLE ONLY" in row["description"] for row in rows))
        self.assertTrue(all(row["raw_reference"].startswith("sample:") for row in rows))
        self.assertEqual({row["source_tool"] for row in rows}, {"Wazuh", "Sysmon"})
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all("SYNTHETIC SAMPLE ONLY" in row["description"] for row in alerts))
        now = datetime.now(timezone.utc)
        event_times = [datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")) for row in rows]
        alert_times = [datetime.fromisoformat(row["created_at"].replace("Z", "+00:00")) for row in alerts]
        self.assertTrue(all((now - timestamp).total_seconds() < 60 for timestamp in event_times))
        self.assertTrue(all((now - timestamp).total_seconds() < 60 for timestamp in alert_times))

        api_alerts = self.client.get("/api/alerts").json()
        self.assertEqual(len(api_alerts), 2)
        self.assertTrue(all(alert["isSimulated"] for alert in api_alerts))
        self.assertEqual(self.client.get("/api/metrics").json()["total_alerts"], 2)


if __name__ == "__main__":
    unittest.main()
