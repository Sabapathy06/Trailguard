from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from backend.app.auth import rate_limiter
from backend.app.main import app
from backend.app.ml.anomaly import evaluate_on_benchmark


class TrailGuardSecurityMlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.prev_db = os.environ.get("TRAILGUARD_DB_PATH")
        self.prev_model_dir = os.environ.get("TRAILGUARD_MODEL_DIR")
        self.prev_gemini = os.environ.get("GEMINI_API_KEY")
        self.prev_ingest_tok = os.environ.get("WAZUH_INGEST_TOKEN")
        self.prev_secret = os.environ.get("AUTH_SECRET")
        self.prev_rl = os.environ.get("TRAILGUARD_DISABLE_RATE_LIMIT")

        os.environ["TRAILGUARD_DB_PATH"] = str(Path(self.temp_dir.name) / "security_test.db")
        os.environ["TRAILGUARD_MODEL_DIR"] = str(Path(self.temp_dir.name) / "models")
        os.environ["AUTH_SECRET"] = "unit-test-hmac-secret-key-32bytes"
        os.environ["TRAILGUARD_DISABLE_RATE_LIMIT"] = "true"
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("WAZUH_INGEST_TOKEN", None)
        rate_limiter.reset()

        self.client_ctx = TestClient(app)
        self.client = self.client_ctx.__enter__()

    def tearDown(self) -> None:
        self.client_ctx.__exit__(None, None, None)
        for key, prev in [
            ("TRAILGUARD_DB_PATH", self.prev_db),
            ("TRAILGUARD_MODEL_DIR", self.prev_model_dir),
            ("GEMINI_API_KEY", self.prev_gemini),
            ("WAZUH_INGEST_TOKEN", self.prev_ingest_tok),
            ("AUTH_SECRET", self.prev_secret),
            ("TRAILGUARD_DISABLE_RATE_LIMIT", self.prev_rl),
        ]:
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        rate_limiter.reset()
        self.temp_dir.cleanup()

    def _bootstrap_admin(self) -> str:
        res = self.client.post(
            "/api/auth/bootstrap",
            json={
                "username": "lead_admin",
                "password": "StrongAdminPassword!1",
                "display_name": "Lead Admin",
            },
        )
        self.assertEqual(res.status_code, 201)
        return res.json()["access_token"]

    def test_detection_rules_false_positive_guard_and_suricata_normalization(self) -> None:
        now = datetime.now(timezone.utc)
        # 1. Benign low-severity event should be stored cleanly WITHOUT fabricating an alert
        benign = {
            "event_id": "EVT-BENIGN-001",
            "timestamp": now.isoformat(),
            "host": "web-node-01",
            "source_tool": "Wazuh",
            "event_type": "Service Heartbeat",
            "severity": "low",
            "description": "Routine healthcheck heartbeat completed normally.",
            "raw_reference": "wazuh:heartbeat:001",
        }
        r_benign = self.client.post("/api/events/ingest", json=benign)
        self.assertEqual(r_benign.status_code, 201)
        self.assertEqual(self.client.get("/api/alerts").json(), [])

        # 2. Malicious event matches RULE-TG-001 + generates alert + ML cold-start score
        attack = {
            "event_id": "EVT-SSH-001",
            "timestamp": now.isoformat(),
            "host": "bastion-01",
            "source_tool": "Wazuh",
            "event_type": "SSH Authentication",
            "severity": "high",
            "description": "Multiple failed password brute force attempts from 185.220.101.4 for user root",
            "raw_reference": "wazuh:rule:5710:ssh-001",
        }
        r_attack = self.client.post("/api/events/ingest", json=attack)
        self.assertEqual(r_attack.status_code, 201)

        # 3. Suricata EVE payload via generic telemetry adapter
        suricata_eve = {
            "source": "suricata",
            "flow_id": "998877",
            "timestamp": now.isoformat(),
            "host": "sensor-dmz-01",
            "src_ip": "198.51.100.77",
            "dest_ip": "10.0.4.12",
            "alert": {
                "signature": "ET TROJAN DNS Tunneling High-Entropy C2 Query",
                "signature_id": 2029911,
                "severity": 2,
            },
        }
        r_suri = self.client.post("/api/events/ingest/telemetry", json=suricata_eve)
        self.assertEqual(r_suri.status_code, 201)
        self.assertEqual(r_suri.json()["source_tool"], "Suricata")

        alerts = self.client.get("/api/alerts").json()
        self.assertEqual(len(alerts), 2)
        ssh_alert = next(a for a in alerts if a["event_id"] == "EVT-SSH-001")
        self.assertEqual(ssh_alert["host"], "bastion-01")
        self.assertEqual(ssh_alert["source_tool"], "Wazuh")
        self.assertIn("RULE-TG-001", ssh_alert["detection_rules"])
        self.assertIsInstance(ssh_alert["anomaly_score"], int)
        self.assertEqual(ssh_alert["model_version"], "provisional-statistical-v1")

    def test_correlation_escalates_incident_and_populates_timeline(self) -> None:
        now = datetime.now(timezone.utc)
        for idx, desc in enumerate(
            [
                "Failed password brute force attempts from 203.0.113.99 targeting user admin",
                "Suspicious sudoers modification and reverse shell /dev/tcp executed by admin from 203.0.113.99",
            ],
            start=1,
        ):
            res = self.client.post(
                "/api/events/ingest",
                json={
                    "event_id": f"EVT-CORR-{idx}",
                    "timestamp": (now + timedelta(seconds=idx * 15)).isoformat(),
                    "host": "db-prod-02",
                    "source_tool": "Sysmon",
                    "event_type": "Host Security Telemetry",
                    "severity": "critical" if idx == 2 else "high",
                    "description": desc,
                    "raw_reference": f"sysmon:corr:{idx}",
                },
            )
            self.assertEqual(res.status_code, 201)

        incidents = self.client.get("/api/incidents").json()
        self.assertGreaterEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["host"], "db-prod-02")
        self.assertGreaterEqual(len(inc["timeline"]), 1)
        self.assertGreaterEqual(len(inc["signals"]), 1)

        analysis = self.client.post("/api/events/EVT-CORR-2/analyze").json()
        self.assertIn("EVT-CORR-1", analysis["correlated_event_ids"])
        self.assertFalse(analysis["is_ai_generated"])
        self.assertEqual(analysis["provider_status"], "unconfigured")

    def test_hybrid_gemini_ai_investigation_when_configured(self) -> None:
        now = datetime.now(timezone.utc)
        self.client.post(
            "/api/events/ingest",
            json={
                "event_id": "EVT-LLM-001",
                "timestamp": now.isoformat(),
                "host": "app-prod-03",
                "source_tool": "Wazuh",
                "event_type": "Container Breakout Attempt",
                "severity": "critical",
                "description": "Attempted container escape via /var/run/docker.sock mount.",
                "raw_reference": "wazuh:docker:001",
            },
        )
        # Placeholder key still counts as unconfigured
        os.environ["GEMINI_API_KEY"] = "MY_GEMINI_API_KEY"
        res_unconf = self.client.post("/api/events/EVT-LLM-001/analyze")
        self.assertEqual(res_unconf.status_code, 200)
        self.assertFalse(res_unconf.json()["is_ai_generated"])
        self.assertEqual(res_unconf.json()["provider_status"], "unconfigured")

        # Real-looking API key invokes Gemini endpoint cleanly
        os.environ["GEMINI_API_KEY"] = "test-live-gemini-key-value"
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": '{"explanation": "High-confidence docker.sock container breakout attempt on app-prod-03.", "recommendations": ["Quarantine offending container immediately", "Inspect host docker daemon audit logs"]}'
                            }
                        ]
                    }
                }
            ]
        }
        with patch("backend.app.security.investigation.httpx.Client") as mock_client_cls:
            mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_response
            res_ai = self.client.post("/api/events/EVT-LLM-001/analyze")

        self.assertEqual(res_ai.status_code, 200)
        data = res_ai.json()
        self.assertTrue(data["is_ai_generated"])
        self.assertEqual(data["ai_provider"], "gemini:gemini-4-hydrogen")
        self.assertEqual(data["provider_status"], "connected")
        self.assertIn("container breakout", data["explanation"])

        # Enriched AI fields synced onto /api/alerts
        alerts = self.client.get("/api/alerts").json()
        self.assertEqual(alerts[0]["ai_explanation"], data["explanation"])
        self.assertEqual(alerts[0]["investigation_status"], "AI_ANALYZED")

    def test_ml_isolation_forest_training_and_benchmark(self) -> None:
        bench = evaluate_on_benchmark()
        self.assertEqual(bench["evaluation_type"], "synthetic_holdout_benchmark")
        self.assertEqual(bench["benign_samples"], 25)
        self.assertEqual(bench["attack_samples"], 15)
        self.assertGreaterEqual(bench["precision"], 0.7)
        self.assertGreaterEqual(bench["recall"], 0.7)

        admin_token = self._bootstrap_admin()
        train_res = self.client.post(
            "/api/ml/train",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"include_synthetic_baseline": True},
        )
        self.assertEqual(train_res.status_code, 200)
        self.assertTrue(train_res.json()["trained"])
        self.assertEqual(train_res.json()["model_version"], "iforest-soc-v1")

        # Subsequent event scored by trained IsolationForest model
        self.client.post(
            "/api/events/ingest",
            json={
                "event_id": "EVT-IFOREST-001",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "host": "fin-srv-01",
                "source_tool": "Sysmon",
                "event_type": "Credential Dumping",
                "severity": "critical",
                "description": "Mimikatz sekurlsa accessed LSASS from external C2 45.33.32.156 as SYSTEM",
                "raw_reference": "sysmon:lsass:001",
            },
        )
        alerts = self.client.get("/api/alerts").json()
        self.assertEqual(alerts[0]["model_version"], "iforest-soc-v1")
        self.assertGreaterEqual(alerts[0]["anomaly_score"], 55)

    def test_rbac_auth_soar_dry_run_audit_and_ingest_token(self) -> None:
        # Unauthenticated writes blocked
        unauth_inc = self.client.post(
            "/api/incidents",
            json={"title": "Test Inc", "description": "Unauthorized create", "severity": "high"},
        )
        self.assertEqual(unauth_inc.status_code, 401)
        self.assertEqual(self.client.get("/api/audit").status_code, 401)

        admin_token = self._bootstrap_admin()
        # Duplicate bootstrap rejected
        dup_boot = self.client.post(
            "/api/auth/bootstrap",
            json={"username": "another", "password": "Password1234", "display_name": "Other"},
        )
        self.assertEqual(dup_boot.status_code, 409)

        # Create analyst + viewer accounts
        self.client.post(
            "/api/auth/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"username": "saba_analyst", "password": "AnalystPassword!1", "role": "analyst", "display_name": "Saba SOC"},
        )
        self.client.post(
            "/api/auth/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"username": "readonly_user", "password": "ViewerPassword!1", "role": "viewer", "display_name": "Readonly"},
        )

        analyst_token = self.client.post(
            "/api/auth/login",
            json={"username": "saba_analyst", "password": "AnalystPassword!1"},
        ).json()["access_token"]
        viewer_token = self.client.post(
            "/api/auth/login",
            json={"username": "readonly_user", "password": "ViewerPassword!1"},
        ).json()["access_token"]

        # Viewer can read audit logs, cannot write incidents or SOAR
        self.assertEqual(
            self.client.get("/api/audit", headers={"Authorization": f"Bearer {viewer_token}"}).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/incidents",
                headers={"Authorization": f"Bearer {viewer_token}"},
                json={"title": "Viewer Create", "description": "Should fail 403", "severity": "medium"},
            ).status_code,
            403,
        )

        # Analyst cannot train ML model (admin-only)
        self.assertEqual(
            self.client.post("/api/ml/train", headers={"Authorization": f"Bearer {analyst_token}"}).status_code,
            403,
        )

        # Analyst creates incident, updates status, posts note, stages + approves dry-run SOAR
        inc_res = self.client.post(
            "/api/incidents",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "title": "Lateral SMB Investigation",
                "description": "Analyst opened investigation on bastion-01.",
                "severity": "high",
                "host": "bastion-01",
            },
        )
        self.assertEqual(inc_res.status_code, 201)
        inc_id = inc_res.json()["incident_id"]

        note_res = self.client.post(
            f"/api/incidents/{inc_id}/notes",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={"content": "Verified SMB session logs against change window."},
        )
        self.assertEqual(note_res.status_code, 201)

        patch_res = self.client.patch(
            f"/api/incidents/{inc_id}",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={"status": "investigating", "assignee": "Saba SOC"},
        )
        self.assertEqual(patch_res.status_code, 200)
        self.assertEqual(patch_res.json()["status"], "investigating")
        self.assertEqual(len(patch_res.json()["notes"]), 1)
        self.assertGreaterEqual(len(patch_res.json()["timeline"]), 3)

        soar_prop = self.client.post(
            "/api/soar/proposals",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "action": "Isolate Host bastion-01",
                "target": "bastion-01",
                "source_ref": inc_id,
                "risk": "HIGH",
                "incident_id": inc_id,
            },
        )
        self.assertEqual(soar_prop.status_code, 201)
        action_id = soar_prop.json()["action_id"]
        self.assertEqual(soar_prop.json()["execution_mode"], "dry_run")

        soar_app = self.client.post(
            f"/api/soar/{action_id}/approve",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={"note": "Dry-run approved for containment drill"},
        )
        self.assertEqual(soar_app.status_code, 200)
        self.assertEqual(soar_app.json()["status"], "APPROVED_DRY_RUN")
        self.assertEqual(soar_app.json()["reviewed_by"], "saba_analyst")

        # Audit trail contains chained entries
        audits = self.client.get("/api/audit", headers={"Authorization": f"Bearer {analyst_token}"}).json()
        self.assertTrue(any("Approve SOAR Action" in a["action"] for a in audits))

        # Ingest token enforcement check
        os.environ["WAZUH_INGEST_TOKEN"] = "super-secret-ingest-token"
        evt_payload = {
            "event_id": "EVT-TOK-001",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "host": "edge-01",
            "source_tool": "Wazuh",
            "event_type": "Auth Probe",
            "severity": "medium",
            "description": "Routine healthcheck ok.",
            "raw_reference": "wazuh:tok:001",
        }
        self.assertEqual(self.client.post("/api/events/ingest", json=evt_payload).status_code, 401)
        ok_tok = self.client.post(
            "/api/events/ingest",
            headers={"X-Ingest-Token": "super-secret-ingest-token"},
            json=evt_payload,
        )
        self.assertEqual(ok_tok.status_code, 201)

    def test_metrics_time_range_filtering_and_rate_limit(self) -> None:
        now = datetime.now(timezone.utc)
        events = [
            ("EVT-R-30M", now - timedelta(minutes=30), "high", "Failed password brute force on host-a"),
            ("EVT-R-5H", now - timedelta(hours=5), "medium", "Port scan nmap detected on host-b"),
            ("EVT-R-3D", now - timedelta(days=3), "critical", "Mimikatz lsass dump detected on host-c"),
        ]
        for eid, ts, sev, desc in events:
            self.assertEqual(
                self.client.post(
                    "/api/events/ingest",
                    json={
                        "event_id": eid,
                        "timestamp": ts.isoformat(),
                        "host": "metrics-host",
                        "source_tool": "Wazuh",
                        "event_type": "Threat Event",
                        "severity": sev,
                        "description": desc,
                        "raw_reference": f"ref:{eid}",
                    },
                ).status_code,
                201,
            )

        m_1h = self.client.get("/api/metrics?range=1h").json()
        m_24h = self.client.get("/api/metrics?range=24h").json()
        m_7d = self.client.get("/api/metrics?range=7d").json()
        self.assertEqual(m_1h["total_events"], 1)
        self.assertEqual(m_24h["total_events"], 2)
        self.assertEqual(m_7d["total_events"], 3)
        self.assertEqual(len(m_7d["timelineSeries"]), 6)

        # Verify rate limiting triggers 429 cleanly
        os.environ["TRAILGUARD_DISABLE_RATE_LIMIT"] = "false"
        rate_limiter.reset()
        hit_429 = False
        for _ in range(35):
            r = self.client.post("/api/auth/login", json={"username": "noone", "password": "bad"})
            if r.status_code == 429:
                hit_429 = True
                break
        self.assertTrue(hit_429)


if __name__ == "__main__":
    unittest.main()
