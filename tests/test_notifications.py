"""Tests for multi-channel Apprise notification service and Telegram migration."""

import json
import os
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.services import filesystem_service, notification_service


class NotificationServiceTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_data_dir = filesystem_service.DATA_DIR
        filesystem_service.DATA_DIR = self._tmpdir.name

    def tearDown(self):
        filesystem_service.DATA_DIR = self._orig_data_dir
        self._tmpdir.cleanup()

    def test_build_apprise_urls_for_all_supported_providers(self):
        self.assertEqual(
            notification_service.build_apprise_url(
                "telegram", {"bot_token": "123:abc", "chat_id": "-10099"}
            ),
            "tgram://123:abc/-10099",
        )
        ntfy_url = notification_service.build_apprise_url(
            "ntfy", {"server_url": "https://ntfy.sh", "topic": "ufw", "priority": "high"}
        )
        self.assertTrue(ntfy_url.startswith("ntfys://ntfy.sh/ufw?"))
        self.assertIn("priority=high", ntfy_url)

        self.assertEqual(
            notification_service.build_apprise_url(
                "slack", {"webhook_url": "https://hooks.slack.com/services/T1/B2/X3"}
            ),
            "slack://T1/B2/X3",
        )
        self.assertEqual(
            notification_service.build_apprise_url(
                "discord", {"webhook_url": "https://discord.com/api/webhooks/999/tok"}
            ),
            "discord://999/tok",
        )
        email_url = notification_service.build_apprise_url(
            "email",
            {
                "smtp_host": "smtp.example.com",
                "smtp_port": "587",
                "security": "starttls",
                "username": "u@example.com",
                "password": "pw",
                "from_email": "ufw@example.com",
                "to_email": "ops@example.com",
            },
        )
        self.assertTrue(email_url.startswith("mailtos://"))
        self.assertIn("smtp.example.com:587", email_url)
        self.assertIn("mode=starttls", email_url)

        import apprise

        for sec in ("starttls", "tls", "none"):
            u = notification_service.build_apprise_url(
                "email",
                {
                    "smtp_host": "mailhog",
                    "smtp_port": "1025",
                    "security": sec,
                    "to_email": "ops@example.com",
                },
            )
            self.assertTrue(apprise.Apprise().add(u), f"Apprise rejected {sec}: {u}")

        hook_url = notification_service.build_apprise_url(
            "webhook", {"webhook_url": "https://hooks.example.com/ufw", "token": "secret"}
        )
        self.assertTrue(hook_url.startswith("jsons://hooks.example.com/ufw"))

        self.assertEqual(
            notification_service.build_apprise_url("custom", {"apprise_url": "gotify://h/t"}),
            "gotify://h/t",
        )

    def test_legacy_telegram_migration_and_secret_masking(self):
        with open(os.path.join(self._tmpdir.name, "config.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "tg_enabled": True,
                    "tg_token": "999:secret-token",
                    "tg_chat_id": "12345",
                    "notify_audit": True,
                    "notify_intrusion": True,
                },
                fh,
            )

        with patch.object(filesystem_service, "CONFIG_FILE", os.path.join(self._tmpdir.name, "config.json")):
            channels = notification_service.load_channels()

        self.assertEqual(len(channels), 1)
        self.assertEqual(channels[0]["type"], "telegram")
        self.assertTrue(channels[0]["enabled"])
        masked = notification_service.mask_channel(channels[0])
        self.assertNotIn("bot_token", masked["config"])
        self.assertTrue(masked["config"]["bot_token_configured"])
        self.assertEqual(masked["config"]["chat_id"], "12345")

    def test_notify_all_dispatches_via_apprise(self):
        notification_service.upsert_channel(
            channel_id=None,
            name="Hook",
            channel_type="webhook",
            enabled=True,
            config={"webhook_url": "https://example.com/hook"},
            events={"audit": True, "intrusion": False},
        )
        with patch("backend.services.notification_service.apprise.Apprise") as mock_cls:
            inst = mock_cls.return_value
            inst.notify.return_value = True
            self.assertTrue(notification_service.notify_all("Title", "Body", event_type="audit"))
            inst.add.assert_called_once()
            call_kwargs = inst.notify.call_args.kwargs
            self.assertIn("UFW Management — Title", call_kwargs["title"])
            self.assertIn("Host:", call_kwargs["body"])
            # Intrusion event should not dispatch to audit-only channel
            self.assertFalse(notification_service.notify_all("Title", "Body", event_type="intrusion"))

        title_h, body_h, fmt_h, _ = notification_service._format_notification(
            "Rule Added", "Action: <allow>", "audit", "email"
        )
        self.assertIn("UFW Management", title_h)
        self.assertIn("&lt;allow&gt;", body_h)
        self.assertEqual(str(fmt_h), "html")
