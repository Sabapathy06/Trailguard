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
        self.previous_api_key = os.environ.get("TRAILGUARD_API_KEY")
        os.environ["TRAILGUARD_DB_PATH"] = str(Path(self.temp_dir.name) / "test.db")
        os.environ.pop("TRAILGUARD_API_KEY", None)
        self.client_context = TestClient(app)
        self.client = self.client_context.__enter__()

    def tearDown(self) -> None:
        self.client_context.__exit__(None, None, None)
        if self.previous_database_path is None:
            os.environ.pop("TRAILGUARD_DB_PATH", None)
        else:
            os.environ["TRAILGUARD_DB_PATH"] = self.previous_database_path
        if self.previous_api_key is None:
            os.environ.pop("TRAILGUARD_API_KEY", None)
        else:
            os.environ["TRAILGUARD_API_KEY"] = self.previous_api_key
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

    def test_pagination_headers_are_exposed_to_frontend(self) -> None:
        response = self.client.get(
            "/api/alerts",
            headers={"Origin": "https://trailguard-frontend.onrender.com"},
        )

        self.assertIn("X-Total-Count", response.headers["access-control-expose-headers"])

    def test_patch_status_preflight_allows_api_key_header(self) -> None:
        response = self.client.options(
            "/api/incidents/INC-FIXTURE",
            headers={
                "Origin": "https://trailguard-frontend.onrender.com",
                "Access-Control-Request-Method": "PATCH",
                "Access-Control-Request-Headers": "content-type,x-api-key",
            },
        )

        self.assertEqual(response.status_code, 200)
        allow_methods = response.headers["access-control-allow-methods"]
        allow_headers = response.headers["access-control-allow-headers"].lower()
        self.assertIn("PATCH", allow_methods)
        self.assertIn("x-api-key", allow_headers)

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

    @staticmethod
    def sample_wazuh_alert(
        alert_id: str = "1774600000.123",
        timestamp: str = "2026-01-15T10:00:00-05:00",
        level: int = 10,
    ) -> dict[str, object]:
        return {
            "id": alert_id,
            "timestamp": timestamp,
            "rule": {
                "id": "5710",
                "level": level,
                "description": "SYNTHETIC FIXTURE: repeated authentication failures",
                "groups": ["authentication_failed", "syslog"],
            },
            "agent": {"id": "001", "name": "fixture-endpoint-01"},
            "full_log": "SYNTHETIC FIXTURE ONLY; no host activity was performed.",
        }

    def test_wazuh_ingest_normalizes_and_persists_event_and_alert(self) -> None:
        response = self.client.post(
            "/api/events/ingest/wazuh",
            json=self.sample_wazuh_alert(),
        )

        self.assertEqual(response.status_code, 201)
        result = response.json()
        self.assertEqual(result["event"]["event_id"], "WAZUH-1774600000.123")
        self.assertEqual(result["event"]["timestamp"], "2026-01-15T15:00:00Z")
        self.assertEqual(result["event"]["host"], "fixture-endpoint-01")
        self.assertEqual(result["event"]["source_tool"], "Wazuh")
        self.assertEqual(result["event"]["event_type"], "Authentication Failed")
        self.assertEqual(result["event"]["severity"], "high")
        self.assertEqual(result["event"]["raw_reference"], "wazuh:alert:1774600000.123")
        self.assertFalse(result["alert"]["isSimulated"])

        with database_connection() as connection:
            event_count = connection.execute(
                "SELECT COUNT(*) FROM security_events"
            ).fetchone()[0]
            alert = connection.execute(
                "SELECT event_id, severity, status FROM alerts"
            ).fetchone()
        self.assertEqual(event_count, 1)
        self.assertEqual(alert["event_id"], result["event"]["event_id"])
        self.assertEqual(alert["severity"], "high")
        self.assertEqual(alert["status"], "open")

    def test_wazuh_ingest_duplicate_and_invalid_alerts(self) -> None:
        payload = self.sample_wazuh_alert()
        first = self.client.post("/api/events/ingest/wazuh", json=payload)
        duplicate = self.client.post("/api/events/ingest/wazuh", json=payload)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(duplicate.json()["error"]["code"], "duplicate_event")

        invalid_timestamp = self.client.post(
            "/api/events/ingest/wazuh",
            json=self.sample_wazuh_alert(
                alert_id="fixture-no-timezone",
                timestamp="2026-01-15T10:00:00",
            ),
        )
        invalid_level = self.client.post(
            "/api/events/ingest/wazuh",
            json=self.sample_wazuh_alert(alert_id="fixture-invalid-level", level=16),
        )
        invalid_host_payload = self.sample_wazuh_alert(alert_id="fixture-blank-host")
        invalid_host_payload["agent"] = {"name": "  "}
        invalid_host = self.client.post(
            "/api/events/ingest/wazuh",
            json=invalid_host_payload,
        )
        self.assertEqual(invalid_timestamp.status_code, 422)
        self.assertEqual(invalid_timestamp.json()["error"]["code"], "validation_error")
        self.assertEqual(invalid_level.status_code, 422)
        self.assertEqual(invalid_host.status_code, 422)

    def test_wazuh_severity_mapping(self) -> None:
        expected = {
            0: "low",
            3: "low",
            4: "medium",
            7: "medium",
            8: "high",
            11: "high",
            12: "critical",
            15: "critical",
        }
        for level, severity in expected.items():
            with self.subTest(level=level):
                response = self.client.post(
                    "/api/events/ingest/wazuh",
                    json=self.sample_wazuh_alert(alert_id=f"fixture-level-{level}", level=level),
                )
                self.assertEqual(response.status_code, 201)
                self.assertEqual(response.json()["event"]["severity"], severity)

    def test_alert_pagination_preserves_array_response(self) -> None:
        for alert_id, timestamp in [
            ("fixture-page-1", "2026-01-15T10:00:00Z"),
            ("fixture-page-2", "2026-01-16T10:00:00Z"),
            ("fixture-page-3", "2026-01-17T10:00:00Z"),
        ]:
            response = self.client.post(
                "/api/events/ingest/wazuh",
                json=self.sample_wazuh_alert(alert_id=alert_id, timestamp=timestamp),
            )
            self.assertEqual(response.status_code, 201)

        page = self.client.get("/api/alerts?limit=2&offset=1")
        self.assertEqual(page.status_code, 200)
        self.assertIsInstance(page.json(), list)
        self.assertEqual(len(page.json()), 2)
        self.assertEqual(
            [alert["event_id"] for alert in page.json()],
            ["WAZUH-fixture-page-2", "WAZUH-fixture-page-1"],
        )
        self.assertEqual(page.headers["x-total-count"], "3")
        self.assertEqual(page.headers["x-limit"], "2")
        self.assertEqual(page.headers["x-offset"], "1")
        self.assertEqual(self.client.get("/api/alerts?offset=3").json(), [])
        self.assertEqual(self.client.get("/api/alerts?limit=101").status_code, 422)

    def test_event_analysis_is_persisted_and_retrievable(self) -> None:
        event = self.sample_event("TEST-EVT-ANALYSIS")
        self.client.post("/api/events/ingest", json=event)

        analysis_response = self.client.post(
            "/api/events/TEST-EVT-ANALYSIS/analyze"
        )
        self.assertEqual(analysis_response.status_code, 200)
        analysis = analysis_response.json()
        self.assertEqual(analysis["event_id"], "TEST-EVT-ANALYSIS")
        self.assertEqual(analysis["input_event_reference"], event["raw_reference"])
        self.assertEqual(analysis["score"], 65)
        self.assertEqual(analysis["severity"], "high")
        self.assertEqual(analysis["model_version"], "severity-priority-v1")
        self.assertIn("not a probability", analysis["explanation"])
        self.assertIn("does not confirm malicious activity", analysis["recommendations"][1])

        repeated_analysis = self.client.post(
            "/api/events/TEST-EVT-ANALYSIS/analyze"
        )
        self.assertEqual(repeated_analysis.status_code, 200)
        self.assertEqual(repeated_analysis.json()["score"], analysis["score"])
        self.assertEqual(
            repeated_analysis.json()["input_event_reference"],
            analysis["input_event_reference"],
        )

        fetched = self.client.get(
            "/api/events/TEST-EVT-ANALYSIS/analysis"
        )
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json(), repeated_analysis.json())
        with database_connection() as connection:
            row = connection.execute(
                "SELECT score, model_version, input_event_reference "
                "FROM event_analyses WHERE event_id = ?",
                ("TEST-EVT-ANALYSIS",),
            ).fetchone()
            analysis_count = connection.execute(
                "SELECT COUNT(*) FROM event_analyses WHERE event_id = ?",
                ("TEST-EVT-ANALYSIS",),
            ).fetchone()[0]
        self.assertEqual(row["score"], 65)
        self.assertEqual(row["model_version"], "severity-priority-v1")
        self.assertEqual(row["input_event_reference"], event["raw_reference"])
        self.assertEqual(analysis_count, 1)

    def test_analysis_scores_are_severity_mappings_and_missing_ids_return_404(self) -> None:
        expected = {
            "low": 10,
            "medium": 35,
            "high": 65,
            "critical": 90,
        }
        for severity, score in expected.items():
            event = self.sample_event(f"TEST-EVT-{severity.upper()}")
            event["severity"] = severity
            with self.subTest(severity=severity):
                ingested = self.client.post("/api/events/ingest", json=event)
                self.assertEqual(ingested.status_code, 201)
                response = self.client.post(
                    f"/api/events/{event['event_id']}/analyze"
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["score"], score)

        missing_event = self.client.post("/api/events/DOES-NOT-EXIST/analyze")
        missing_analysis = self.client.get("/api/events/DOES-NOT-EXIST/analysis")
        self.assertEqual(missing_event.status_code, 404)
        self.assertEqual(missing_event.json()["error"]["code"], "event_not_found")
        self.assertEqual(missing_analysis.status_code, 404)
        self.assertEqual(
            missing_analysis.json()["error"]["code"],
            "analysis_not_found",
        )

    def test_incident_create_associations_detail_and_status_history(self) -> None:
        ingested = self.client.post("/api/events/ingest", json=self.sample_event("INC-EVT-001"))
        self.assertEqual(ingested.status_code, 201)
        with database_connection() as connection:
            connection.execute(
                """
                INSERT INTO alerts (
                    alert_id, event_id, title, severity, description, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "INC-ALT-001",
                    "INC-EVT-001",
                    "Incident fixture alert",
                    "high",
                    "SYNTHETIC FIXTURE: incident test",
                    "open",
                    "2026-12-03T12:00:00Z",
                ),
            )

        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Fixture incident",
                "description": "SYNTHETIC FIXTURE: grouped test alert",
                "severity": "high",
                "status": "open",
                "alert_ids": ["INC-ALT-001"],
                "event_ids": ["INC-EVT-001"],
            },
        )
        self.assertEqual(created.status_code, 201)
        incident = created.json()
        self.assertTrue(incident["incident_id"].startswith("INC-"))
        self.assertEqual(incident["alert_ids"], ["INC-ALT-001"])
        self.assertEqual(incident["event_ids"], ["INC-EVT-001"])
        self.assertEqual(incident["history"][0]["previous_status"], None)
        self.assertEqual(incident["history"][0]["new_status"], "open")

        fetched = self.client.get(f"/api/incidents/{incident['incident_id']}")
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json(), incident)

        os.environ["TRAILGUARD_API_KEY"] = "fixture-status-key"
        updated = self.client.patch(
            f"/api/incidents/{incident['incident_id']}",
            json={"status": "investigating", "description": "Updated fixture investigation"},
            headers={"X-API-Key": "fixture-status-key"},
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["status"], "investigating")
        self.assertEqual(updated.json()["description"], "Updated fixture investigation")
        self.assertEqual(len(updated.json()["history"]), 2)
        self.assertEqual(updated.json()["history"][1]["previous_status"], "open")
        self.assertEqual(updated.json()["history"][1]["new_status"], "investigating")

        resolved = self.client.patch(
            f"/api/incidents/{incident['incident_id']}",
            json={"status": "resolved"},
            headers={"X-API-Key": "fixture-status-key"},
        )
        self.assertEqual(resolved.status_code, 200)
        self.assertEqual(resolved.json()["status"], "resolved")

    def test_incident_validation_missing_associations_and_optional_status_key(self) -> None:
        missing = self.client.post(
            "/api/incidents",
            json={
                "title": "Missing association fixture",
                "description": "SYNTHETIC FIXTURE",
                "severity": "medium",
                "alert_ids": ["MISSING-ALT"],
                "event_ids": ["MISSING-EVT"],
            },
        )
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.json()["error"]["code"], "alert_not_found")

        invalid_status = self.client.post(
            "/api/incidents",
            json={
                "title": "Invalid status fixture",
                "description": "SYNTHETIC FIXTURE",
                "severity": "low",
                "status": "blocked",
            },
        )
        self.assertEqual(invalid_status.status_code, 422)

        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Authorization fixture",
                "description": "SYNTHETIC FIXTURE",
                "severity": "low",
            },
        )
        self.assertEqual(created.status_code, 201)
        incident_id = created.json()["incident_id"]

        unconfigured = self.client.patch(
            f"/api/incidents/{incident_id}",
            json={"status": "resolved"},
        )
        self.assertEqual(unconfigured.status_code, 503)
        self.assertEqual(
            unconfigured.json()["error"]["code"],
            "status_updates_disabled",
        )

        os.environ["TRAILGUARD_API_KEY"] = "fixture-api-key"
        unauthorized = self.client.patch(
            f"/api/incidents/{incident_id}",
            json={"status": "resolved"},
        )
        authorized = self.client.patch(
            f"/api/incidents/{incident_id}",
            json={"status": "resolved"},
            headers={"X-API-Key": "fixture-api-key"},
        )
        self.assertEqual(unauthorized.status_code, 401)
        self.assertEqual(unauthorized.json()["error"]["code"], "unauthorized")
        self.assertEqual(authorized.status_code, 200)
        self.assertEqual(authorized.json()["status"], "resolved")

        missing_detail = self.client.get("/api/incidents/INC-MISSING")
        no_changes = self.client.patch(
            f"/api/incidents/{incident_id}",
            json={},
        )
        self.assertEqual(missing_detail.status_code, 404)
        self.assertEqual(missing_detail.json()["error"]["code"], "incident_not_found")
        self.assertEqual(no_changes.status_code, 400)
        self.assertEqual(no_changes.json()["error"]["code"], "no_changes")

    def test_incident_update_rejects_explicit_null_values(self) -> None:
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Null update fixture",
                "description": "SYNTHETIC FIXTURE",
                "severity": "low",
            },
        )
        self.assertEqual(created.status_code, 201)
        response = self.client.patch(
            f"/api/incidents/{created.json()['incident_id']}",
            json={"description": None},
        )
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
