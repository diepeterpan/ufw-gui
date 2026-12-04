"""Tests for time-based rule schedules and scheduler transitions."""

import os
import tempfile
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import ufw_router
from backend.services import filesystem_service, inactive_rules_service, schedules_service

_ACTIVE_SSH = (
    "Status: active\n\n"
    "     To                         Action      From\n"
    "     --                         ------      ----\n"
    "[ 1] 22/tcp                     ALLOW IN    Anywhere\n"
)

_EMPTY_STATUS = "Status: active\n"


@asynccontextmanager
async def _noop_lock():
    yield


class RuleSchedulesTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_data_dir = filesystem_service.DATA_DIR
        filesystem_service.DATA_DIR = self._tmpdir.name

    def tearDown(self):
        filesystem_service.DATA_DIR = self._orig_data_dir
        self._tmpdir.cleanup()

    def test_evaluate_daytime_overnight_and_expired_windows(self):
        daytime = {
            "enabled": True,
            "days": [0],  # Monday
            "start_time": "08:00",
            "end_time": "18:00",
        }
        mon_10 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)  # Monday
        mon_20 = datetime(2026, 11, 30, 20, 0, tzinfo=timezone.utc)
        self.assertEqual(schedules_service.evaluate_schedule_window(daytime, mon_10), ("active", False))
        self.assertEqual(schedules_service.evaluate_schedule_window(daytime, mon_20), ("inactive", False))

        overnight = {
            "enabled": True,
            "days": [0],  # Monday night -> Tuesday 06:00
            "start_time": "22:00",
            "end_time": "06:00",
        }
        tue_03 = datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc)  # Tuesday 03:00
        self.assertEqual(schedules_service.evaluate_schedule_window(overnight, tue_03), ("active", False))

        expired = {
            "enabled": True,
            "days": [0, 1, 2, 3, 4],
            "start_time": "00:00",
            "end_time": "23:59",
            "expires_at": "2026-11-01T00:00:00+00:00",
        }
        self.assertEqual(schedules_service.evaluate_schedule_window(expired, mon_10), ("expired", True))

    async def test_reconcile_disables_outside_window_and_reenables_inside_window(self):
        ssh_rule = {
            "action": "allow",
            "port": "22",
            "proto": "tcp",
            "ip": "",
            "src_ip": "",
            "src_port": "",
            "dst_ip": "",
            "interface": "",
            "in_interface": "",
            "out_interface": "",
            "comment": "",
            "app": "",
            "direction": "in",
            "log_mode": "",
        }
        # Save using legacy single-rule format to verify auto-migration + multi-rule compatibility
        schedules_service.save_schedules(
            [
                {
                    "id": "sched1",
                    "name": "Day SSH",
                    "enabled": True,
                    "days": [0],
                    "start_time": "08:00",
                    "end_time": "18:00",
                    "expires_at": "",
                    "rules": [{"rule": ssh_rule, "inactive_rule_id": None}],
                    "last_state": None,
                }
            ]
        )

        # Outside window -> moves active rule into inactive_rules.json
        run_mock_out = AsyncMock(side_effect=[_ACTIVE_SSH, "", _EMPTY_STATUS])
        mon_20 = datetime(2026, 11, 30, 20, 0, tzinfo=timezone.utc)
        with (
            patch.object(ufw_router, "run_ufw", run_mock_out),
            patch("backend.services.schedules_service.recovery_state_lock", _noop_lock),
            patch("backend.services.schedules_service.has_unresolved_recovery_marker", return_value=False),
            patch("backend.services.schedules_service.log_action"),
        ):
            transitions = await schedules_service.reconcile_schedules_once(now_dt=mon_20)
        self.assertEqual(transitions, 1)
        self.assertEqual(len(inactive_rules_service.load_inactive_rules()), 1)

        # Inside window -> re-enables from inactive_rules.json
        run_mock_in = AsyncMock(side_effect=[_EMPTY_STATUS, "", _ACTIVE_SSH])
        mon_10 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
        with (
            patch.object(ufw_router, "run_ufw", run_mock_in),
            patch("backend.services.schedules_service.recovery_state_lock", _noop_lock),
            patch("backend.services.schedules_service.has_unresolved_recovery_marker", return_value=False),
            patch("backend.services.schedules_service.log_action"),
        ):
            transitions_in = await schedules_service.reconcile_schedules_once(now_dt=mon_10)
        self.assertEqual(transitions_in, 1)
        self.assertEqual(inactive_rules_service.load_inactive_rules(), [])
