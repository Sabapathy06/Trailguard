import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from backend.app.database import database_connection, initialize_database
from backend.app.notifications import dispatch_security_alert, notification_channel_status


class NotificationsAndRestrictedFolderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env_backup = dict(os.environ)
        os.environ.pop("DATABASE_URL", None)
        for key in (
            "GMAIL_SMTP_USER",
            "GMAIL_APP_PASSWORD",
            "ALERT_EMAIL_TO",
            "ALERT_WHATSAPP_TO",
            "WHATSAPP_CLOUD_TOKEN",
            "WHATSAPP_PHONE_NUMBER_ID",
            "ALERT_CUSTOM_TITLE",
            "ALERT_CUSTOM_MESSAGE",
        ):
            os.environ.pop(key, None)
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["TRAILGUARD_DB_PATH"] = os.path.join(self._tmpdir.name, "vault.db")
        initialize_database()

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._env_backup)
        self._tmpdir.cleanup()

    def test_notification_status_masks_recipients_and_hides_secrets(self) -> None:
        os.environ["GMAIL_SMTP_USER"] = "soc@example.com"
        os.environ["GMAIL_APP_PASSWORD"] = "super-secret-app-pw"
        os.environ["ALERT_EMAIL_TO"] = "pavan@example.com"
        os.environ["WHATSAPP_CLOUD_TOKEN"] = "secret-meta-token-123"
        os.environ["WHATSAPP_PHONE_NUMBER_ID"] = "123456789012345"
        os.environ["ALERT_WHATSAPP_TO"] = "+91 98765 43210"

        status = notification_channel_status()
        self.assertTrue(status["gmail"]["configured"])
        self.assertEqual(status["gmail"]["recipient"], "pa***@example.com")
        self.assertTrue(status["whatsapp"]["configured"])
        self.assertEqual(status["whatsapp"]["provider"], "meta_cloud")
        self.assertEqual(status["whatsapp"]["recipient"], "***3210")

        serialized = str(status)
        self.assertNotIn("super-secret-app-pw", serialized)
        self.assertNotIn("secret-meta-token-123", serialized)

    @patch("backend.app.notifications.smtplib.SMTP_SSL")
    @patch("backend.app.notifications.urllib.request.urlopen")
    def test_dispatch_security_alert_sends_gmail_and_meta_cloud(
        self, mock_urlopen: MagicMock, mock_smtp_ssl: MagicMock
    ) -> None:
        os.environ["GMAIL_SMTP_USER"] = "soc@example.com"
        os.environ["GMAIL_APP_PASSWORD"] = "app-pass-1234"
        os.environ["ALERT_EMAIL_TO"] = "owner@example.com"
        os.environ["WHATSAPP_CLOUD_TOKEN"] = "meta-token-999"
        os.environ["WHATSAPP_PHONE_NUMBER_ID"] = "987654321"
        os.environ["ALERT_WHATSAPP_TO"] = "919876543210"

        mock_smtp_instance = MagicMock()
        mock_smtp_ssl.return_value.__enter__.return_value = mock_smtp_instance
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        result = dispatch_security_alert(
            title="Wrong Password",
            message="Unauthorized attempt on Finance Vault",
            severity="critical",
            alert_id="AL-VAULT-1",
        )
        self.assertTrue(result["any_sent"])
        self.assertTrue(result["gmail"]["sent"])
        self.assertTrue(result["whatsapp"]["sent"])
        self.assertEqual(result["summary"], "Gmail sent, WhatsApp sent")
        mock_smtp_instance.login.assert_called_once()
        mock_smtp_instance.send_message.assert_called_once()
        mock_urlopen.assert_called_once()

    @patch("backend.app.notifications.urllib.request.urlopen")
    def test_meta_cloud_multi_recipient_parallel_delivery(self, mock_urlopen: MagicMock) -> None:
        os.environ["WHATSAPP_CLOUD_TOKEN"] = "secret-meta-token"
        os.environ["WHATSAPP_PHONE_NUMBER_ID"] = "112233445566"
        os.environ["ALERT_WHATSAPP_TO"] = "+919876500001,+919876500002,+919876500003,+919876500004"

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        status = notification_channel_status()
        self.assertEqual(status["whatsapp"]["provider"], "meta_cloud")
        self.assertEqual(status["whatsapp"]["recipient_count"], 4)
        self.assertNotIn("secret-meta-token", str(status))

        result = dispatch_security_alert(
            title="Restricted Folder Breach Attempt",
            message="Wrong password entered 1x",
            severity="critical",
            alert_id="AL-VAULT-4",
        )
        self.assertTrue(result["whatsapp"]["sent"])
        self.assertEqual(result["whatsapp"]["sent_count"], 4)
        self.assertEqual(result["whatsapp"]["total_count"], 4)
        self.assertEqual(mock_urlopen.call_count, 4)

    def test_database_tables_created_for_restricted_folders(self) -> None:
        with database_connection() as conn:
            tables = {
                row["name"]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
        self.assertIn("restricted_folders", tables)
        self.assertIn("restricted_folder_history", tables)

    def test_evaluate_folder_access_correct_vs_wrong_password(self) -> None:
        import sys
        import types

        # Provide minimal FastAPI/Pydantic stubs only if absent in container python
        injected: list[str] = []
        if "fastapi" not in sys.modules:
            try:
                import fastapi  # noqa: F401
            except ImportError:
                fa = types.ModuleType("fastapi")
                fa.APIRouter = lambda **kw: types.SimpleNamespace(
                    get=lambda *a, **k: (lambda fn: fn),
                    post=lambda *a, **k: (lambda fn: fn),
                    patch=lambda *a, **k: (lambda fn: fn),
                    delete=lambda *a, **k: (lambda fn: fn),
                )
                fa.Depends = lambda fn=None: fn
                fa.HTTPException = Exception
                fa.Query = lambda default=None, **kw: default
                fa.Request = object
                fa.status = types.SimpleNamespace(HTTP_201_CREATED=201)
                sys.modules["fastapi"] = fa
                injected.append("fastapi")

                fa_sec = types.ModuleType("fastapi.security")
                fa_sec.HTTPAuthorizationCredentials = object
                fa_sec.HTTPBearer = lambda **kw: object()
                sys.modules["fastapi.security"] = fa_sec
                injected.append("fastapi.security")

                fa_resp = types.ModuleType("fastapi.responses")
                fa_resp.JSONResponse = dict
                sys.modules["fastapi.responses"] = fa_resp
                injected.append("fastapi.responses")

        if "pydantic" not in sys.modules:
            try:
                import pydantic  # noqa: F401
            except ImportError:
                pd = types.ModuleType("pydantic")
                pd.BaseModel = type("BaseModel", (), {})
                pd.ConfigDict = lambda **kw: kw
                pd.Field = lambda *a, **kw: None
                pd.field_validator = lambda *a, **kw: (lambda fn: fn)
                pd.model_validator = lambda *a, **kw: (lambda fn: fn)
                sys.modules["pydantic"] = pd
                injected.append("pydantic")

        try:
            from backend.app.auth import hash_password
            from backend.app.restricted_folders import _evaluate_and_record_folder_access

            pw_hash = hash_password("VaultSecret#99")
            with database_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO restricted_folders (
                        folder_id, name, folder_path, description, password_hash,
                        severity_on_fail, notify_phone, created_by, created_at, is_active
                    ) VALUES (?, ?, ?, ?, ?, 'critical', 1, 'admin', '2026-12-21T00:00:00Z', 1)
                    """,
                    ("FLD-TEST1", "Finance Vault", "/srv/finance", "Sensitive docs", pw_hash),
                )
                folder_row = conn.execute(
                    "SELECT * FROM restricted_folders WHERE folder_id = 'FLD-TEST1'"
                ).fetchone()

            # 1. Correct password -> history ONLY, NO alert, NO phone notification
            with patch("backend.app.restricted_folders.dispatch_security_alert") as mock_dispatch:
                granted, res_ok = _evaluate_and_record_folder_access(
                    folder_row=folder_row,
                    password="VaultSecret#99",
                    actor="alice",
                    source_ip="10.0.0.5",
                )
                self.assertTrue(granted)
                self.assertIsNone(res_ok["alert"])
                mock_dispatch.assert_not_called()

            # 2. Wrong password -> IMMEDIATE alert + history DENIED + phone notification
            with patch(
                "backend.app.restricted_folders.dispatch_security_alert",
                return_value={"summary": "Gmail sent, WhatsApp sent", "any_sent": True},
            ) as mock_dispatch:
                granted, res_bad = _evaluate_and_record_folder_access(
                    folder_row=folder_row,
                    password="WrongPassword123",
                    actor="intruder",
                    source_ip="203.0.113.99",
                )
                self.assertFalse(granted)
                self.assertIsNotNone(res_bad["alert"])
                self.assertEqual(res_bad["alert"]["severity"], "critical")
                self.assertEqual(res_bad["notification_summary"], "Gmail sent, WhatsApp sent")
                mock_dispatch.assert_called_once()

            with database_connection() as conn:
                alert_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                history_rows = conn.execute(
                    "SELECT outcome, alert_id FROM restricted_folder_history ORDER BY accessed_at ASC"
                ).fetchall()
                self.assertEqual(alert_count, 1)
                self.assertEqual(len(history_rows), 2)
                self.assertEqual(history_rows[0]["outcome"], "GRANTED")
                self.assertIsNone(history_rows[0]["alert_id"])
                self.assertEqual(history_rows[1]["outcome"], "DENIED")
                self.assertIsNotNone(history_rows[1]["alert_id"])

            # 3. Separate write password: view password unlocks view ONLY, fails write scope!
            write_hash = hash_password("AdminWrite#42")
            with database_connection() as conn:
                conn.execute(
                    "UPDATE restricted_folders SET write_password_hash = ? WHERE folder_id = 'FLD-TEST1'",
                    (write_hash,),
                )
                folder_row_dual = conn.execute(
                    "SELECT * FROM restricted_folders WHERE folder_id = 'FLD-TEST1'"
                ).fetchone()

            with patch(
                "backend.app.restricted_folders.dispatch_security_alert",
                return_value={"summary": "Gmail sent", "any_sent": True},
            ) as mock_dispatch:
                ok_view, _ = _evaluate_and_record_folder_access(
                    folder_row=folder_row_dual,
                    password="VaultSecret#99",
                    actor="viewer1",
                    source_ip="10.0.0.6",
                    scope="view",
                )
                self.assertTrue(ok_view)
                mock_dispatch.assert_not_called()

                ok_write_with_view_pw, res_write_fail = _evaluate_and_record_folder_access(
                    folder_row=folder_row_dual,
                    password="VaultSecret#99",
                    actor="viewer1:write",
                    source_ip="10.0.0.6",
                    scope="write",
                )
                self.assertFalse(ok_write_with_view_pw)
                self.assertIn("write/edit", res_write_fail["alert"]["title"].lower())
                mock_dispatch.assert_called_once()

                mock_dispatch.reset_mock()
                ok_write, res_write_ok = _evaluate_and_record_folder_access(
                    folder_row=folder_row_dual,
                    password="AdminWrite#42",
                    actor="admin:write",
                    source_ip="10.0.0.6",
                    scope="write",
                )
                self.assertTrue(ok_write)
                self.assertIsNone(res_write_ok["alert"])
                mock_dispatch.assert_not_called()
        finally:
            for mod in injected:
                sys.modules.pop(mod, None)

    def test_folder_guard_lock_unlock_commands_and_launcher(self) -> None:
        from pathlib import Path
        from backend.forwarders.restricted_folder_guard import (
            build_lock_command,
            build_unlock_command,
            create_double_click_launcher,
        )

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "My Secret Docs"
            folder.mkdir()

            win_lock = build_lock_command(folder, system="Windows", user="PC\\pavan")
            self.assertEqual(win_lock[0], "icacls")
            self.assertIn("/deny", win_lock)
            win_unlock = build_unlock_command(folder, system="Windows", user="PC\\pavan")
            self.assertEqual(win_unlock[0], "icacls")
            self.assertIn("/remove:d", win_unlock)

            lin_lock = build_lock_command(folder, system="Linux")
            self.assertEqual(lin_lock[:2], ["chmod", "000"])
            lin_unlock = build_unlock_command(folder, system="Linux")
            self.assertEqual(lin_unlock[:2], ["chmod", "700"])

            bat = create_double_click_launcher(
                folder_path=folder,
                folder_id="FLD-ABC123",
                api_url="https://example.com",
                system="Windows",
            )
            self.assertTrue(bat.exists())
            self.assertTrue(bat.name.endswith(".bat"))
            self.assertIn("--manage-lock --gui", bat.read_text(encoding="utf-8"))

            sh = create_double_click_launcher(
                folder_path=folder,
                folder_id="FLD-ABC123",
                api_url="https://example.com",
                system="Linux",
            )
            self.assertTrue(sh.exists())
            self.assertTrue(sh.name.endswith(".sh"))
            self.assertIn("--manage-lock --gui", sh.read_text(encoding="utf-8"))

            from backend.forwarders.restricted_folder_guard import build_lock_screen_command

            self.assertEqual(
                build_lock_screen_command(system="Windows"),
                ["rundll32.exe", "user32.dll,LockWorkStation"],
            )
            self.assertEqual(
                build_lock_screen_command(system="Darwin"),
                ["pmset", "displaysleepnow"],
            )
            self.assertEqual(
                build_lock_screen_command(system="Linux"),
                ["loginctl", "lock-session"],
            )

            bat_lock = create_double_click_launcher(
                folder_path=folder,
                folder_id="FLD-ABC123",
                api_url="https://example.com",
                system="Windows",
                lock_screen=True,
                read_only=True,
            )
            bat_lock_text = bat_lock.read_text(encoding="utf-8")
            self.assertIn("--lock-screen", bat_lock_text)
            self.assertIn("--read-only", bat_lock_text)

            from backend.forwarders.restricted_folder_guard import (
                _diff_snapshots,
                build_readonly_lock_command,
            )

            win_ro = build_readonly_lock_command(folder, system="Windows", user="PC\\pavan")
            self.assertEqual(win_ro[0], "icacls")
            self.assertIn("WD,AD,DC,DE", win_ro[-1])
            self.assertEqual(build_readonly_lock_command(folder, system="Linux")[:2], ["chmod", "500"])

            diff = _diff_snapshots(
                {"keep.txt": (10, 1), "mod.txt": (10, 1), "gone.txt": (10, 1)},
                {"keep.txt": (10, 1), "mod.txt": (12, 2), "new.txt": (5, 3)},
            )
            self.assertEqual(diff["added"], ["new.txt"])
            self.assertEqual(diff["modified"], ["mod.txt"])
            self.assertEqual(diff["deleted"], ["gone.txt"])

    @patch("backend.app.notifications.smtplib.SMTP_SSL")
    @patch("backend.app.notifications.urllib.request.urlopen")
    def test_custom_alert_message_template_rendering(
        self, mock_urlopen: MagicMock, mock_smtp_ssl: MagicMock
    ) -> None:
        os.environ["GMAIL_SMTP_USER"] = "soc@example.com"
        os.environ["GMAIL_APP_PASSWORD"] = "app-pass-1234"
        os.environ["ALERT_EMAIL_TO"] = "owner@example.com"
        os.environ["WHATSAPP_CLOUD_TOKEN"] = "secret-meta-token"
        os.environ["WHATSAPP_PHONE_NUMBER_ID"] = "112233445566"
        os.environ["ALERT_WHATSAPP_TO"] = "+919876500001"
        os.environ["ALERT_CUSTOM_TITLE"] = "Intruder on {folder_name}!"
        os.environ["ALERT_CUSTOM_MESSAGE"] = (
            "ALERT: {actor} ({source_ip}) failed password on {folder_path}. Unknown: {unknown_key}"
        )

        mock_smtp_instance = MagicMock()
        mock_smtp_ssl.return_value.__enter__.return_value = mock_smtp_instance
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        result = dispatch_security_alert(
            title="Default Title",
            message="Default body",
            severity="critical",
            alert_id="AL-CUSTOM-1",
            context={
                "folder_name": "restricted zone",
                "folder_path": "D:\\restricted zone",
                "actor": "pavan",
                "source_ip": "10.0.0.8",
            },
        )
        self.assertTrue(result["any_sent"])

        sent_email = mock_smtp_instance.send_message.call_args.args[0]
        self.assertEqual(sent_email["Subject"], "Intruder on restricted zone!")
        self.assertIn("pavan (10.0.0.8) failed password on D:\\restricted zone", sent_email.get_content())
        self.assertIn("{unknown_key}", sent_email.get_content())

        sent_req = mock_urlopen.call_args.args[0]
        sent_body = sent_req.data.decode("utf-8")
        self.assertIn("pavan (10.0.0.8) failed password", sent_body)


if __name__ == "__main__":
    unittest.main()
