from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from backend.app.database import database_connection, initialize_database
from backend.app.ml.anomaly import (
    AnomalyModelManager,
    evaluate_on_benchmark,
    extract_features,
    validate_telemetry_for_ml,
)
from backend.app.models import EventAnalysis, SecurityEvent, WazuhAlertInput
from backend.app.security.correlation import (
    CorrelationConfig,
    correlate_event,
    correlate_telemetry_batch,
    link_or_create_correlated_incident,
)
from backend.app.security.detection_engine import DetectionEngine, evaluate_detection
from backend.app.security.investigation import (
    GeminiProviderAdapter,
    HybridThreatInvestigator,
    ProviderGenerationResult,
    ai_provider_status,
)
from backend.app.security.normalizer import (
    NormalizationError,
    extract_valid_ips,
    normalize_generic_source_payload,
    normalize_security_event,
    normalize_wazuh_alert,
)


class FakeProviderAdapter:
    def __init__(self, configured: bool, result: ProviderGenerationResult) -> None:
        self.provider_name = "mock"
        self.model_name = result.model
        self._configured = configured
        self._result = result

    def is_configured(self) -> bool:
        return self._configured

    def generate_investigation(self, context: dict) -> ProviderGenerationResult:
        return self._result


class KevinSecurityAndMlUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.prev_db = os.environ.get("TRAILGUARD_DB_PATH")
        self.prev_model_dir = os.environ.get("TRAILGUARD_MODEL_DIR")
        self.prev_gemini = os.environ.get("GEMINI_API_KEY")

        os.environ["TRAILGUARD_DB_PATH"] = str(Path(self.temp_dir.name) / "kevin_unit.db")
        os.environ["TRAILGUARD_MODEL_DIR"] = str(Path(self.temp_dir.name) / "models")
        os.environ.pop("GEMINI_API_KEY", None)
        initialize_database()

    def tearDown(self) -> None:
        for key, prev in [
            ("TRAILGUARD_DB_PATH", self.prev_db),
            ("TRAILGUARD_MODEL_DIR", self.prev_model_dir),
            ("GEMINI_API_KEY", self.prev_gemini),
        ]:
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        self.temp_dir.cleanup()

    def test_normalizer_supports_wazuh_sysmon_suricata_ipv6_and_strict_validation(self) -> None:
        now = datetime(2026, 4, 2, 14, 30, 0, tzinfo=timezone.utc)

        # IPv4 + IPv6 extraction ignores clock times like 10:15:30
        ips = extract_valid_ips(
            "Time 10:15:30 src=185.220.101.4 dst=[2001:db8:85a3::8a2e:370:7334]:443"
        )
        self.assertEqual(ips, ["185.220.101.4", "2001:db8:85a3::8a2e:370:7334"])

        # Wazuh normalization preserves null optionals without fabrication
        wazuh_input = WazuhAlertInput(
            id="9001",
            timestamp=now,
            agent={"name": "bastion-01"},
            rule={"id": "5712", "level": 10, "description": "SSH brute force attempt", "groups": ["sshd"]},
        )
        t_wazuh = normalize_wazuh_alert(wazuh_input)
        self.assertEqual(t_wazuh.event_id, "WAZUH-9001")
        self.assertEqual(t_wazuh.severity, "high")
        self.assertEqual(t_wazuh.rule_id, "5712")
        self.assertIsNone(t_wazuh.source_ip)
        self.assertIsNone(t_wazuh.username)
        self.assertEqual(t_wazuh.evidence_references, ["wazuh:alert:9001"])

        # Sysmon adapter normalization
        t_sysmon = normalize_generic_source_payload(
            {
                "source_tool": "Sysmon",
                "EventRecordID": "4421",
                "EventID": 10,
                "UtcTime": "2026-04-02 14:31:00.123",
                "Computer": "fin-ws-09",
                "Image": "C:\\Tools\\procdump.exe",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                "User": "CORP\\jdoe",
                "RuleName": "technique_id=T1003.001",
            }
        )
        self.assertEqual(t_sysmon.source_tool, "Sysmon")
        self.assertEqual(t_sysmon.host, "fin-ws-09")
        self.assertEqual(t_sysmon.severity, "high")
        self.assertEqual(t_sysmon.username, "CORP\\jdoe")
        self.assertEqual(t_sysmon.rule_id, "technique_id=T1003.001")

        # Suricata adapter normalization
        t_suri = normalize_generic_source_payload(
            {
                "source": "suricata",
                "flow_id": "998877",
                "timestamp": now.isoformat(),
                "sensor": "sensor-dmz-01",
                "src_ip": "198.51.100.77",
                "dest_ip": "2001:db8::5",
                "alert": {
                    "signature": "ET TROJAN DNS Tunneling C2",
                    "signature_id": 2029911,
                    "severity": 1,
                    "category": "trojan-activity",
                },
            }
        )
        self.assertEqual(t_suri.event_id, "SURICATA-998877")
        self.assertEqual(t_suri.severity, "critical")
        self.assertEqual(t_suri.destination_ip, "2001:db8::5")

        # Strict validation errors on malformed payloads
        with self.assertRaises(NormalizationError):
            normalize_generic_source_payload("not-a-dict")  # type: ignore[arg-type]
        with self.assertRaises(NormalizationError):
            normalize_generic_source_payload({"source": "suricata", "flow_id": "1"})  # missing timestamp/host
        with self.assertRaises(NormalizationError):
            normalize_generic_source_payload(
                {"source": "sysmon", "EventID": 1, "UtcTime": "2026-04-02 14:31:00"}  # missing record id & host
            )

    def test_detection_engine_rules_overrides_missing_evidence_and_custom_config(self) -> None:
        now = datetime(2026, 4, 2, 15, 0, 0, tzinfo=timezone.utc)

        # Benign baseline suppressed cleanly
        benign = normalize_security_event(
            SecurityEvent(
                event_id="EVT-BEN-1",
                timestamp=now,
                host="web-01",
                source_tool="Wazuh",
                event_type="Healthcheck",
                severity="low",
                description="Routine healthcheck heartbeat completed; no security activity was performed.",
                raw_reference="wazuh:hb:1",
            )
        )
        d_benign = evaluate_detection(benign)
        self.assertFalse(d_benign.should_generate_alert)
        self.assertTrue(d_benign.is_benign_test_event)

        # Threat override defeats injected benign marker
        disguised_attack = normalize_security_event(
            SecurityEvent(
                event_id="EVT-DISG-1",
                timestamp=now,
                host="db-01",
                source_tool="Sysmon",
                event_type="Process Access",
                severity="medium",
                description="Routine healthcheck benign text paired with mimikatz lsass credential dump attempt",
                raw_reference="unavailable",
            )
        )
        d_disguised = evaluate_detection(disguised_attack)
        self.assertTrue(d_disguised.should_generate_alert)
        self.assertFalse(d_disguised.is_benign_test_event)
        self.assertEqual(d_disguised.effective_severity, "critical")
        self.assertFalse(d_disguised.has_raw_evidence)
        self.assertIn("unavailable", d_disguised.confidence_note.lower())
        self.assertTrue(any(r["rule_id"] == "RULE-TG-006" for r in d_disguised.matched_rules))

        # Custom configurable engine: disable built-in rule and add custom rule
        custom_engine = DetectionEngine(disabled_rule_ids={"RULE-TG-006"})
        custom_engine.register_rule_from_dict(
            {
                "rule_id": "RULE-CUSTOM-99",
                "title": "Custom Vault Token Access",
                "mitre_id": "T1552",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "Unsecured Credentials",
                "severity": "high",
                "weight": 0.85,
                "pattern": r"vault-root-token",
            }
        )
        custom_event = normalize_security_event(
            SecurityEvent(
                event_id="EVT-CUST-1",
                timestamp=now,
                host="vault-01",
                source_tool="Wazuh",
                event_type="Secret Access",
                severity="medium",
                description="Observed unauthorized export of vault-root-token from process env",
                raw_reference="wazuh:vault:99",
            )
        )
        d_custom = custom_engine.evaluate(custom_event)
        self.assertTrue(d_custom.should_generate_alert)
        self.assertEqual([r["rule_id"] for r in d_custom.matched_rules], ["RULE-CUSTOM-99"])
        self.assertIn("vault-root-token", d_custom.matched_indicators)

    def test_correlation_matches_entities_time_windows_and_guards_against_unrelated_noise(self) -> None:
        now = datetime(2026, 4, 2, 16, 0, 0, tzinfo=timezone.utc)
        target = normalize_security_event(
            SecurityEvent(
                event_id="EVT-C-NOW",
                timestamp=now,
                host="app-prod-01",
                source_tool="Sysmon",
                event_type="Credential Access",
                severity="high",
                description="Failed password brute force from 203.0.113.50 targeting user deploy towards 10.20.0.15",
                raw_reference="sysmon:evt:now",
            ),
            extra_meta={"rule_id": "RULE-TG-001", "source_ip": "203.0.113.50", "destination_ip": "10.20.0.15"},
        )
        det = evaluate_detection(target)
        ml_res = AnomalyModelManager().score_telemetry(target, rule_weight=det.rule_weight)

        candidates = [
            # Same host 10m ago
            {
                "event_id": "EVT-C-HOST",
                "timestamp": (now - timedelta(minutes=10)).isoformat(),
                "host": "app-prod-01",
                "source_tool": "Wazuh",
                "event_type": "Process Exec",
                "severity": "medium",
                "description": "Unusual shell invocation",
                "raw_reference": "wazuh:1",
            },
            # Different host, shared source_ip 20m ago
            {
                "event_id": "EVT-C-SRCIP",
                "timestamp": (now - timedelta(minutes=20)).isoformat(),
                "host": "gateway-02",
                "source_tool": "Suricata",
                "event_type": "Network Scan",
                "severity": "medium",
                "description": "Outbound scan from 203.0.113.50 detected",
                "raw_reference": "suricata:2",
            },
            # Different host, shared destination_ip + rule_id
            {
                "event_id": "EVT-C-DSTIP",
                "timestamp": (now - timedelta(minutes=5)).isoformat(),
                "host": "fw-edge-01",
                "source_tool": "Suricata",
                "event_type": "Firewall Alert",
                "severity": "medium",
                "description": "Blocked connection to 10.20.0.15 matching RULE-TG-001",
                "raw_reference": "suricata:3",
            },
            # Same user on another host
            {
                "event_id": "EVT-C-USER",
                "timestamp": (now - timedelta(minutes=12)).isoformat(),
                "host": "jump-01",
                "source_tool": "Wazuh",
                "event_type": "Sudo Exec",
                "severity": "high",
                "description": "Sudo failure for user=deploy on tty0",
                "raw_reference": "wazuh:4",
            },
            # Out of 60m window (should NOT correlate)
            {
                "event_id": "EVT-C-OLD",
                "timestamp": (now - timedelta(minutes=95)).isoformat(),
                "host": "app-prod-01",
                "source_tool": "Wazuh",
                "event_type": "Credential Access",
                "severity": "high",
                "description": "Old failure from 203.0.113.50 for user deploy",
                "raw_reference": "wazuh:old",
            },
            # Unrelated event on unrelated host (should NOT correlate)
            {
                "event_id": "EVT-C-NOISE",
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "host": "print-srv-09",
                "source_tool": "Wazuh",
                "event_type": "Spooler Notice",
                "severity": "low",
                "description": "Paper tray refilled by operator=bob",
                "raw_reference": "wazuh:noise",
            },
        ]

        corr = correlate_telemetry_batch(
            telemetry=target,
            candidate_events=candidates,
            detection=det,
            ml_result=ml_res,
            config=CorrelationConfig(window_minutes=60),
        )
        self.assertEqual(set(corr.correlated_event_ids), {"EVT-C-HOST", "EVT-C-SRCIP", "EVT-C-DSTIP", "EVT-C-USER"})
        self.assertNotIn("EVT-C-OLD", corr.correlated_event_ids)
        self.assertNotIn("EVT-C-NOISE", corr.correlated_event_ids)
        self.assertTrue(corr.should_escalate_incident)
        self.assertIn("destination_ip", corr.matched_dimensions)

        # Verify SQLite incident correlation persistence against Pavan's schema
        with database_connection() as conn:
            for item in [
                target,
                normalize_generic_source_payload(
                    {
                        "event_id": "EVT-DB-1",
                        "timestamp": (now - timedelta(minutes=4)).isoformat(),
                        "host": "app-prod-01",
                        "source_tool": "Wazuh",
                        "event_type": "Failed Login",
                        "severity": "high",
                        "description": "Failed password from 203.0.113.50 for user deploy",
                        "raw_reference": "wazuh:db:1",
                    }
                ),
                normalize_generic_source_payload(
                    {
                        "event_id": "EVT-DB-2",
                        "timestamp": (now - timedelta(minutes=2)).isoformat(),
                        "host": "app-prod-01",
                        "source_tool": "Sysmon",
                        "event_type": "Shell Exec",
                        "severity": "high",
                        "description": "EncodedCommand bash spawned by user deploy from 203.0.113.50",
                        "raw_reference": "sysmon:db:2",
                    }
                ),
            ]:
                conn.execute(
                    """
                    INSERT INTO security_events (event_id, timestamp, host, source_tool, event_type, severity, description, raw_reference)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.event_id,
                        item.timestamp.isoformat().replace("+00:00", "Z"),
                        item.host,
                        item.source_tool,
                        item.event_type,
                        item.severity,
                        item.description,
                        item.raw_reference,
                    ),
                )
            conn.execute(
                """
                INSERT INTO alerts (alert_id, event_id, title, severity, description, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("ALT-C-1", target.event_id, target.event_type, det.effective_severity, target.description, "open", now.isoformat()),
            )
            db_corr = correlate_event(conn, target, det, ml_res)
            inc_id = link_or_create_correlated_incident(conn, target, det, ml_res, db_corr, "ALT-C-1")
            self.assertIsNotNone(inc_id)
            row = conn.execute("SELECT added_at FROM incident_events WHERE incident_id = ?", (inc_id,)).fetchone()
            self.assertIsNotNone(row)
            self.assertTrue(bool(row["added_at"]))

    def test_ml_anomaly_validation_training_determinism_and_corruption_guards(self) -> None:
        mgr = AnomalyModelManager()
        now = datetime(2026, 4, 2, 23, 0, 0, tzinfo=timezone.utc)
        sample = normalize_security_event(
            SecurityEvent(
                event_id="EVT-ML-1",
                timestamp=now,
                host="fin-srv-01",
                source_tool="Sysmon",
                event_type="Credential Dumping",
                severity="critical",
                description="Mimikatz lsass dump from 45.33.32.156 user=administrator",
                raw_reference="sysmon:ml:1",
            )
        )

        # Validation rejects invalid input cleanly
        bad_telemetry = normalize_security_event(sample.to_security_event())
        bad_telemetry.severity = "bogus"
        with self.assertRaises(ValueError):
            validate_telemetry_for_ml(bad_telemetry)
        with self.assertRaises(ValueError):
            extract_features(sample, rule_weight=1.5)

        # Strict non-provisional scoring reports unavailable when model is not trained
        strict_untrained = mgr.score_telemetry(sample, rule_weight=0.9, allow_provisional=False)
        self.assertIsNone(strict_untrained.score)
        self.assertEqual(strict_untrained.model_state, "model_unavailable")

        # Training without synthetic baseline rejects < 15 real rows cleanly
        with database_connection() as conn:
            res_insufficient = mgr.train_from_database(conn, include_synthetic_baseline=False)
            self.assertFalse(res_insufficient["trained"])
            self.assertEqual(res_insufficient["model_state"], "model_unavailable")

            # Train with explicit synthetic bootstrap for cold-start demo/test environment
            res_trained = mgr.train_from_database(conn, include_synthetic_baseline=True)
            self.assertTrue(res_trained["trained"])
            self.assertEqual(res_trained["model_version"], "iforest-soc-v1")
            self.assertTrue(res_trained["used_synthetic_bootstrap"])

        # Deterministic repeatable inference
        s1 = mgr.score_telemetry(sample, rule_weight=0.95, allow_provisional=False)
        s2 = mgr.score_telemetry(sample, rule_weight=0.95, allow_provisional=False)
        self.assertEqual(s1.model_state, "trained_ml")
        self.assertEqual(s1.score, s2.score)
        self.assertIsNotNone(s1.score)

        # Explicit synthetic holdout benchmark disclosure
        bench = evaluate_on_benchmark()
        self.assertEqual(bench["evaluation_type"], "synthetic_holdout_benchmark")
        self.assertTrue(bench["is_synthetic_benchmark"])
        self.assertFalse(bench["production_telemetry_evaluated"])

        # Corrupt artifact path must NOT crash inference or pretend to be trained
        model_path = Path(os.environ["TRAILGUARD_MODEL_DIR"]) / "iforest_soc_v1.joblib"
        model_path.write_bytes(b"corrupted-not-joblib")
        corrupt_strict = mgr.score_telemetry(sample, rule_weight=0.9, allow_provisional=False)
        self.assertEqual(corrupt_strict.model_state, "model_unavailable")
        self.assertIsNotNone(corrupt_strict.model_load_error)

    def test_hybrid_investigation_provider_modes_no_secret_leak_and_models_contract(self) -> None:
        now = datetime(2026, 4, 2, 18, 0, 0, tzinfo=timezone.utc)
        event = SecurityEvent(
            event_id="EVT-INV-1",
            timestamp=now,
            host="k8s-worker-04",
            source_tool="Wazuh",
            event_type="Container Escape Attempt",
            severity="critical",
            description="Attempted privileged container escape via /var/run/docker.sock",
            raw_reference="wazuh:k8s:004",
        )

        # 1. Placeholder key treated as unconfigured
        os.environ["GEMINI_API_KEY"] = "MY_GEMINI_API_KEY"
        self.assertFalse(ai_provider_status()["configured"])
        inv_unconf = HybridThreatInvestigator()
        report_unconf = inv_unconf.investigate_structured(event)
        self.assertFalse(report_unconf.is_ai_generated)
        self.assertEqual(report_unconf.provider_status, "unconfigured")
        self.assertEqual(report_unconf.investigation_status, "completed_local_fallback")
        self.assertIsInstance(report_unconf.anomaly_score, int)
        self.assertIn("severity='critical'", report_unconf.severity_rationale)
        self.assertEqual(report_unconf.evidence_references, ["wazuh:k8s:004"])
        # Pydantic contract compatibility check
        api_analysis = inv_unconf.investigate(event)
        self.assertIsInstance(api_analysis, EventAnalysis)

        # 2. Strict non-provisional mode without trained model yields anomaly_score=None cleanly
        strict_report = inv_unconf.investigate_structured(event, allow_provisional_ml=False)
        self.assertIsNone(strict_report.anomaly_score)
        self.assertEqual(strict_report.investigation_status, "provider_unavailable")
        self.assertEqual(strict_report.analysis_method, "rule_based")

        # 3. Mocked Gemini adapter success + httpx path without leaking secret key
        secret_sentinel = "AIzaTestSecretShouldNeverLeak98765"
        os.environ["GEMINI_API_KEY"] = secret_sentinel

        mock_ok = MagicMock()
        mock_ok.status_code = 200
        mock_ok.json.return_value = {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": json.dumps(
                                    {
                                        "explanation": "Validated docker.sock mount attempt on k8s-worker-04 requiring pod isolation verification.",
                                        "recommendations": [
                                            "Inspect container runtime socket ACLs",
                                            "Capture running pod manifest and UID map",
                                        ],
                                    }
                                )
                            }
                        ]
                    }
                }
            ]
        }
        with patch("backend.app.security.investigation.httpx.Client") as mock_client:
            mock_client.return_value.__enter__.return_value.post.return_value = mock_ok
            gemini_inv = HybridThreatInvestigator(provider=GeminiProviderAdapter(model_name="gemini-2.5-flash"))
            report_ai = gemini_inv.investigate_structured(event)

        self.assertTrue(report_ai.is_ai_generated)
        self.assertEqual(report_ai.provider_status, "connected")
        self.assertEqual(report_ai.investigation_status, "completed")
        self.assertEqual(report_ai.analysis_method, "llm_gemini")
        self.assertIn("docker.sock", report_ai.explanation)
        self.assertNotIn(secret_sentinel, report_ai.explanation)

        # 4. Provider HTTP error falls back gracefully and NEVER leaks key
        mock_err = MagicMock()
        mock_err.status_code = 429
        with patch("backend.app.security.investigation.httpx.Client") as mock_client:
            mock_client.return_value.__enter__.return_value.post.return_value = mock_err
            report_err = gemini_inv.investigate_structured(event)

        self.assertFalse(report_err.is_ai_generated)
        self.assertEqual(report_err.provider_status, "provider_error")
        self.assertEqual(report_err.investigation_status, "provider_error")
        self.assertNotIn(secret_sentinel, report_err.explanation)
        self.assertNotIn(secret_sentinel, " ".join(report_err.recommended_next_steps))


if __name__ == "__main__":
    unittest.main()
