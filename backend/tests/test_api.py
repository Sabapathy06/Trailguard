import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.auth import create_access_token, hash_password
from backend.app.database import database_connection, initialize_database
from backend.app.main import app, configured_cors_origins
from backend.app.models import AuthUserPublic


class TrailGuardApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_database_path = os.environ.get("TRAILGUARD_DB_PATH")
        self.previous_api_key = os.environ.get("TRAILGUARD_API_KEY")
        self.previous_gemini_key = os.environ.get("GEMINI_API_KEY")
        self.previous_ingest_token = os.environ.get("WAZUH_INGEST_TOKEN")
        self.previous_require_reads = os.environ.get("TRAILGUARD_REQUIRE_AUTH_FOR_READS")
        self.previous_require_ingest = os.environ.get("TRAILGUARD_REQUIRE_INGEST_TOKEN")
        self.previous_bootstrap_enabled = os.environ.get("AUTH_BOOTSTRAP_ENABLED")
        self.previous_cors_origins = os.environ.get("CORS_ORIGINS")
        os.environ["TRAILGUARD_DB_PATH"] = str(Path(self.temp_dir.name) / "test.db")
        os.environ.pop("TRAILGUARD_API_KEY", None)
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("WAZUH_INGEST_TOKEN", None)
        os.environ.pop("TRAILGUARD_REQUIRE_AUTH_FOR_READS", None)
        os.environ.pop("TRAILGUARD_REQUIRE_INGEST_TOKEN", None)
        os.environ.pop("AUTH_BOOTSTRAP_ENABLED", None)
        os.environ.pop("CORS_ORIGINS", None)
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
        if self.previous_gemini_key is None:
            os.environ.pop("GEMINI_API_KEY", None)
        else:
            os.environ["GEMINI_API_KEY"] = self.previous_gemini_key
        if self.previous_ingest_token is None:
            os.environ.pop("WAZUH_INGEST_TOKEN", None)
        else:
            os.environ["WAZUH_INGEST_TOKEN"] = self.previous_ingest_token
        if self.previous_require_reads is None:
            os.environ.pop("TRAILGUARD_REQUIRE_AUTH_FOR_READS", None)
        else:
            os.environ["TRAILGUARD_REQUIRE_AUTH_FOR_READS"] = self.previous_require_reads
        if self.previous_require_ingest is None:
            os.environ.pop("TRAILGUARD_REQUIRE_INGEST_TOKEN", None)
        else:
            os.environ["TRAILGUARD_REQUIRE_INGEST_TOKEN"] = self.previous_require_ingest
        if self.previous_bootstrap_enabled is None:
            os.environ.pop("AUTH_BOOTSTRAP_ENABLED", None)
        else:
            os.environ["AUTH_BOOTSTRAP_ENABLED"] = self.previous_bootstrap_enabled
        if self.previous_cors_origins is None:
            os.environ.pop("CORS_ORIGINS", None)
        else:
            os.environ["CORS_ORIGINS"] = self.previous_cors_origins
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

    def test_auth_and_ml_status_are_mounted_and_training_is_protected(self) -> None:
        auth_status = self.client.get("/api/auth/status")
        ml_status = self.client.get("/api/ml/status")
        unauthorized_train = self.client.post("/api/ml/train")

        self.assertEqual(auth_status.status_code, 200)
        self.assertTrue(auth_status.json()["bootstrap_required"])
        self.assertEqual(ml_status.status_code, 200)
        self.assertIn("ml", ml_status.json())
        self.assertIn("ai", ml_status.json())
        self.assertEqual(unauthorized_train.status_code, 401)

    def test_public_admin_bootstrap_can_be_disabled_for_hosted_deployments(self) -> None:
        os.environ["AUTH_BOOTSTRAP_ENABLED"] = "false"
        response = self.client.post(
            "/api/auth/bootstrap",
            json={"username": "fixture-admin", "password": "fixture-password"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["detail"]["error"]["code"], "bootstrap_disabled")

    def test_authenticated_incident_notes_alert_triage_and_dry_run_soar(self) -> None:
        now = "2026-01-15T10:00:00Z"
        user = AuthUserPublic(
            user_id="USR-FIXTURE-ADMIN",
            username="fixture-admin",
            role="admin",
            display_name="Fixture Admin",
            created_at=now,
        )
        with database_connection() as connection:
            connection.execute(
                "INSERT INTO users (user_id, username, password_hash, role, display_name, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    user.user_id,
                    user.username,
                    hash_password("fixture-password"),
                    user.role,
                    user.display_name,
                    now,
                ),
            )
        headers = {"Authorization": f"Bearer {create_access_token(user)}"}
        os.environ["TRAILGUARD_REQUIRE_AUTH_FOR_READS"] = "true"
        self.assertEqual(self.client.get("/api/metrics").status_code, 401)
        self.assertEqual(self.client.get("/api/metrics", headers=headers).status_code, 200)
        training = self.client.post(
            "/api/ml/train",
            json={"include_synthetic_baseline": False},
            headers=headers,
        )
        self.assertEqual(training.status_code, 200)
        self.assertFalse(training.json()["trained"])
        self.assertEqual(training.json()["model_state"], "model_unavailable")
        training_default = self.client.post("/api/ml/train", headers=headers)
        self.assertEqual(training_default.status_code, 200)
        self.assertFalse(training_default.json()["trained"])
        self.assertEqual(training_default.json()["model_state"], "model_unavailable")

        ingested = self.client.post(
            "/api/events/ingest/wazuh",
            json=self.sample_wazuh_alert(alert_id="fixture-ops-workflow"),
        )
        self.assertEqual(ingested.status_code, 201)
        alert_id = ingested.json()["alert"]["alert_id"]
        event_id = ingested.json()["event"]["event_id"]
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Fixture investigation",
                "description": "SYNTHETIC FIXTURE: workflow test",
                "severity": "high",
                "host": "fixture-endpoint-01",
                "linked_event_id": event_id,
                "linked_alert_id": alert_id,
                "tactics": ["Credential Access"],
            },
            headers=headers,
        )
        self.assertEqual(created.status_code, 201)
        incident_id = created.json()["incident_id"]

        note = self.client.post(
            f"/api/incidents/{incident_id}/notes",
            json={"content": "Fixture analyst note"},
            headers=headers,
        )
        self.assertEqual(note.status_code, 201)
        self.assertEqual(note.json()["author"], user.display_name)
        self.assertEqual(
            self.client.get(f"/api/incidents/{incident_id}", headers=headers).json()["notes"][0]["content"],
            "Fixture analyst note",
        )

        triaged = self.client.patch(
            f"/api/alerts/{alert_id}",
            json={"status": "triaged"},
            headers=headers,
        )
        self.assertEqual(triaged.status_code, 200)
        self.assertEqual(triaged.json()["status"], "triaged")

        proposal = self.client.post(
            "/api/soar/proposals",
            json={
                "action": "Stage temporary rate limit",
                "target": "203.0.113.10",
                "source_ref": "fixture:source",
                "risk": "MEDIUM",
                "incident_id": incident_id,
                "alert_id": alert_id,
            },
            headers=headers,
        )
        self.assertEqual(proposal.status_code, 201)
        action_id = proposal.json()["action_id"]
        approved = self.client.post(
            f"/api/soar/{action_id}/approve",
            json={"note": "Fixture approval only"},
            headers=headers,
        )
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["status"], "APPROVED_DRY_RUN")
        self.assertEqual(approved.json()["execution_mode"], "dry_run")
        self.assertEqual(self.client.get("/api/soar/queue", headers=headers).status_code, 200)
        self.assertGreaterEqual(len(self.client.get("/api/audit", headers=headers).json()), 3)

    def test_render_frontend_origin_is_allowed_by_cors(self) -> None:
        response = self.client.get(
            "/health",
            headers={"Origin": "https://trailguard-frontend.onrender.com"},
        )
        self.assertEqual(
            response.headers["access-control-allow-origin"],
            "https://trailguard-frontend.onrender.com",
        )

    def test_cors_origins_are_configurable_without_permissive_wildcards(self) -> None:
        os.environ["CORS_ORIGINS"] = "https://soc.example, http://localhost:5173/"
        self.assertEqual(
            configured_cors_origins(),
            ["https://soc.example", "http://localhost:5173"],
        )
        os.environ["CORS_ORIGINS"] = "*"
        with self.assertRaises(RuntimeError):
            configured_cors_origins()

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
                "Access-Control-Request-Headers": "authorization,content-type,x-api-key",
            },
        )

        self.assertEqual(response.status_code, 200)
        allow_methods = response.headers["access-control-allow-methods"]
        allow_headers = response.headers["access-control-allow-headers"].lower()
        self.assertIn("PATCH", allow_methods)
        self.assertIn("authorization", allow_headers)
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

    def test_ingest_token_is_enforced_when_configured(self) -> None:
        os.environ["WAZUH_INGEST_TOKEN"] = "fixture-ingest-token"
        denied = self.client.post("/api/events/ingest", json=self.sample_event("TOKEN-REJECTED"))
        accepted = self.client.post(
            "/api/events/ingest",
            json=self.sample_event("TOKEN-ACCEPTED"),
            headers={"X-Ingest-Token": "fixture-ingest-token"},
        )
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(accepted.status_code, 201)

    def test_ingestion_fails_closed_when_required_token_is_missing(self) -> None:
        os.environ["TRAILGUARD_REQUIRE_INGEST_TOKEN"] = "true"
        response = self.client.post("/api/events/ingest", json=self.sample_event("TOKEN-NOT-CONFIGURED"))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"]["error"]["code"], "ingest_auth_unconfigured")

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
        self.assertTrue(result["alert"]["isSimulated"])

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

    def test_generic_telemetry_ingest_runs_detection_and_ml_pipeline(self) -> None:
        response = self.client.post(
            "/api/events/ingest/telemetry",
            json={
                "source_tool": "Sysmon",
                "EventRecordID": "fixture-pipeline-001",
                "EventID": 10,
                "UtcTime": "2026-01-15 10:00:00",
                "Computer": "fixture-workstation-01",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                "description": "SYNTHETIC FIXTURE: mimikatz credential access test",
            },
        )

        self.assertEqual(response.status_code, 201)
        result = response.json()
        self.assertEqual(result["event"]["source_tool"], "Sysmon")
        self.assertIsNotNone(result["anomaly_score"])
        self.assertTrue(result["alert"]["isSimulated"])
        self.assertIn("RULE-TG-006", result["alert"]["detection_rules"])
        self.assertIsNotNone(result["correlated_incident_id"])

        analysis = self.client.post(f"/api/events/{result['event']['event_id']}/analyze")
        self.assertEqual(analysis.status_code, 200)
        self.assertFalse(analysis.json()["is_ai_generated"])
        self.assertIn("RULE-TG-006", analysis.json()["detection_rules"])
        self.assertEqual(
            self.client.get(f"/api/events/{result['event']['event_id']}/analysis").json(),
            analysis.json(),
        )

        with database_connection() as connection:
            row = connection.execute(
                "SELECT anomaly_score, model_version, detection_rules_json FROM alerts "
                "WHERE event_id = ?",
                (result["event"]["event_id"],),
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertIsNotNone(row["anomaly_score"])
        self.assertIn("RULE-TG-006", row["detection_rules_json"])

    def test_generic_telemetry_rejects_bad_payload_and_suppresses_benign_baseline(self) -> None:
        invalid = self.client.post("/api/events/ingest/telemetry", json={"source": "sysmon"})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(invalid.json()["error"]["code"], "invalid_telemetry")

        benign = self.client.post(
            "/api/events/ingest/telemetry",
            json={
                "source_tool": "Sysmon",
                "EventRecordID": "fixture-benign-001",
                "EventID": 1,
                "UtcTime": "2026-01-15 10:00:00",
                "Computer": "fixture-workstation-02",
                "description": "Routine healthcheck; no security activity was performed.",
            },
        )
        self.assertEqual(benign.status_code, 201)
        self.assertIsNone(benign.json()["alert"])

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

    def test_existing_database_migration_preserves_incident_event_links(self) -> None:
        legacy_path = Path(self.temp_dir.name) / "legacy.db"
        legacy_connection = sqlite3.connect(legacy_path)
        try:
            legacy_connection.executescript(
                """
                CREATE TABLE incidents (incident_id TEXT PRIMARY KEY);
                CREATE TABLE security_events (event_id TEXT PRIMARY KEY);
                CREATE TABLE incident_events (
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    event_id TEXT NOT NULL REFERENCES security_events(event_id),
                    PRIMARY KEY (incident_id, event_id)
                );
                INSERT INTO incidents VALUES ('INC-LEGACY');
                INSERT INTO security_events VALUES ('EVT-LEGACY');
                INSERT INTO security_events VALUES ('EVT-LEGACY-2');
                INSERT INTO incident_events VALUES ('INC-LEGACY', 'EVT-LEGACY');
                """
            )
        finally:
            legacy_connection.close()

        os.environ["TRAILGUARD_DB_PATH"] = str(legacy_path)
        try:
            initialize_database()
            with database_connection() as connection:
                columns = {
                    row["name"] for row in connection.execute("PRAGMA table_info(incident_events)")
                }
                existing = connection.execute(
                    "SELECT incident_id, event_id FROM incident_events"
                ).fetchone()
                connection.execute(
                    "INSERT INTO incident_events (incident_id, event_id, added_at) "
                    "VALUES (?, ?, ?)",
                    ("INC-LEGACY", "EVT-LEGACY-2", "2026-01-15T10:00:00Z"),
                )
            self.assertIn("added_at", columns)
            self.assertEqual(existing["incident_id"], "INC-LEGACY")
            self.assertEqual(existing["event_id"], "EVT-LEGACY")
        finally:
            os.environ["TRAILGUARD_DB_PATH"] = str(Path(self.temp_dir.name) / "test.db")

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
        self.assertTrue(alerts[0]["isSimulated"])
        self.assertEqual(incidents[0]["incident_id"], "TEST-INC-001")
        self.assertEqual(metrics["total_events"], 1)
        self.assertEqual(metrics["total_alerts"], 1)
        self.assertEqual(metrics["high_alerts"], 1)
        self.assertEqual(metrics["active_incidents"], 1)
        self.assertEqual(metrics["resolved_incidents"], 0)

    def test_startup_removes_only_explicitly_labeled_synthetic_seed_data(self) -> None:
        timestamp = datetime.now(timezone.utc).isoformat()
        with database_connection() as connection:
            connection.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, host, source_tool, event_type, severity,
                    description, raw_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "SAMPLE-EVT-001",
                    timestamp,
                    "sample-host",
                    "Wazuh",
                    "Synthetic event",
                    "low",
                    "SYNTHETIC SAMPLE ONLY — test fixture",
                    "sample:test",
                ),
            )
            connection.execute(
                """
                INSERT INTO alerts (
                    alert_id, event_id, title, severity, description, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "SAMPLE-ALT-001",
                    "SAMPLE-EVT-001",
                    "Synthetic alert",
                    "low",
                    "SYNTHETIC SAMPLE ONLY — test fixture",
                    "open",
                    timestamp,
                ),
            )
            connection.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, host, source_tool, event_type, severity,
                    description, raw_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "REAL-EVT-001",
                    timestamp,
                    "real-host",
                    "Wazuh",
                    "Authentication event",
                    "low",
                    "Forwarded by configured source",
                    "wazuh:real-001",
                ),
            )
        initialize_database()

        with database_connection() as connection:
            event_ids = {
                row["event_id"]
                for row in connection.execute("SELECT event_id FROM security_events")
            }
            alert_ids = {
                row["alert_id"] for row in connection.execute("SELECT alert_id FROM alerts")
            }
        self.assertNotIn("SAMPLE-EVT-001", event_ids)
        self.assertNotIn("SAMPLE-ALT-001", alert_ids)
        self.assertIn("REAL-EVT-001", event_ids)


if __name__ == "__main__":
    unittest.main()
