"""Tests for disabled rules storage, hash-aware re-enable, bulk delete/disable, and export/import."""

import os
import tempfile
import unittest
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import ufw_router
from backend.services import (
    disabled_rules_service,
    filesystem_service,
    inactive_rules_service,
    schedules_service,
)

_STATUS_TWO_RULES = (
    "Status: active\n\n"
    "     To                         Action      From\n"
    "     --                         ------      ----\n"
    "[ 1] 22/tcp                     ALLOW IN    Anywhere                   # ssh\n"
    "[ 2] 80/tcp                     ALLOW IN    Anywhere                   # web\n"
)

_STATUS_ONE_RULE = (
    "Status: active\n\n"
    "     To                         Action      From\n"
    "     --                         ------      ----\n"
    "[ 1] 22/tcp                     ALLOW IN    Anywhere                   # ssh\n"
)

_STATUS_DIFFERENT_RULE = (
    "Status: active\n\n"
    "     To                         Action      From\n"
    "     --                         ------      ----\n"
    "[ 1] 443/tcp                    ALLOW IN    Anywhere                   # https\n"
)


@asynccontextmanager
async def _noop_lock():
    yield


class DisabledAndBulkRulesTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_data_dir = filesystem_service.DATA_DIR
        filesystem_service.DATA_DIR = self._tmpdir.name

    def tearDown(self):
        filesystem_service.DATA_DIR = self._orig_data_dir
        self._tmpdir.cleanup()

    async def test_disable_rule_and_reenable_exact_position_when_hash_matches(self):
        run_mock = AsyncMock(
            side_effect=[
                _STATUS_TWO_RULES,
                "",
                _STATUS_ONE_RULE,
                _STATUS_ONE_RULE,
                "",
            ]
        )
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
            patch.object(ufw_router, "log_action"),
        ):
            res = await ufw_router.disable_rule(
                rule_id="2",
                if_match=None,
                user={"username": "admin", "role": "superadmin"},
            )
            disabled_id = res["disabled_rule"]["id"]
            self.assertEqual(res["disabled_rule"]["original_position"], 2)

            listed = await ufw_router.list_disabled_rules(user={"username": "admin", "role": "superadmin"})
            self.assertEqual(len(listed["disabled_rules"]), 1)

            enable_res = await ufw_router.enable_disabled_rule(
                disabled_id=disabled_id,
                confirm_append=False,
                user={"username": "admin", "role": "superadmin"},
            )
            self.assertEqual(enable_res["mode"], "inserted")

            insert_args = run_mock.call_args_list[4].args
            self.assertEqual(insert_args[:2], ("insert", "2"))

            listed_after = await ufw_router.list_disabled_rules(user={"username": "admin", "role": "superadmin"})
            self.assertEqual(listed_after["disabled_rules"], [])

    async def test_enable_disabled_rule_409_on_hash_mismatch_then_confirm_append(self):
        run_mock = AsyncMock(
            side_effect=[
                _STATUS_TWO_RULES,
                "",
                _STATUS_ONE_RULE,
                _STATUS_DIFFERENT_RULE,  # mismatch -> 409
                _STATUS_DIFFERENT_RULE,  # confirm_append=True -> append
                "",
            ]
        )
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
            patch.object(ufw_router, "log_action"),
        ):
            res = await ufw_router.disable_rule(
                rule_id="2",
                if_match=None,
                user={"username": "admin", "role": "superadmin"},
            )
            disabled_id = res["disabled_rule"]["id"]

            with self.assertRaises(HTTPException) as exc:
                await ufw_router.enable_disabled_rule(
                    disabled_id=disabled_id,
                    confirm_append=False,
                    user={"username": "admin", "role": "superadmin"},
                )
            self.assertEqual(exc.exception.status_code, 409)
            self.assertIn("position_changed", exc.exception.detail)

            append_res = await ufw_router.enable_disabled_rule(
                disabled_id=disabled_id,
                confirm_append=True,
                user={"username": "admin", "role": "superadmin"},
            )
            self.assertEqual(append_res["mode"], "appended")
            append_args = run_mock.call_args_list[5].args
            self.assertNotEqual(append_args[0], "insert")

    async def test_bulk_delete_and_bulk_disable_sort_descending(self):
        run_mock = AsyncMock(
            side_effect=[
                "",  # bulk_delete: delete 2
                "",  # bulk_delete: delete 1
                _STATUS_TWO_RULES,  # bulk_disable: get_rules before
                "",  # bulk_disable: delete 2
                "",  # bulk_disable: delete 1
                "Status: active\n",  # bulk_disable: get_rules after
            ]
        )
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
            patch.object(ufw_router, "log_action"),
        ):
            del_res = await ufw_router.bulk_delete_rules(
                rule_ids=[1, 2],
                if_match=None,
                user={"username": "admin", "role": "superadmin"},
            )
            self.assertEqual(del_res["deleted"], 2)
            self.assertEqual(run_mock.call_args_list[0].args, ("--force", "delete", "2"))
            self.assertEqual(run_mock.call_args_list[1].args, ("--force", "delete", "1"))

            dis_res = await ufw_router.bulk_disable_rules(
                rule_ids=[1, 2],
                if_match=None,
                user={"username": "admin", "role": "superadmin"},
            )
            self.assertEqual(dis_res["disabled"], 2)
            self.assertEqual(len(disabled_rules_service.load_disabled_rules()), 2)

    async def test_export_and_import_include_disabled_rules(self):
        disabled_rules_service.add_disabled_rule(
            rule_export={"action": "allow", "direction": "in", "port": "8080", "proto": "tcp"},
            summary={"to": "8080/tcp", "action": "ALLOW IN", "from": "Anywhere"},
            original_position=3,
            disabled_rules_hash="abc",
            username="admin",
        )
        schedules_service.save_schedules(
            [
                {
                    "id": "sched_exp",
                    "name": "Office",
                    "enabled": True,
                    "days": [0, 1],
                    "start_time": "08:00",
                    "end_time": "18:00",
                    "expires_at": "",
                    "rule": {"action": "allow", "direction": "in", "port": "22", "proto": "tcp"},
                }
            ]
        )
        run_mock = AsyncMock(return_value=_STATUS_ONE_RULE)
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
            patch.object(ufw_router, "log_action"),
        ):
            exported = await ufw_router.export_rules(user={"username": "admin", "role": "superadmin"})
            self.assertEqual(len(exported["rules"]), 1)
            self.assertEqual(len(exported["disabled_rules"]), 1)
            self.assertEqual(len(exported["inactive_rules"]), 0)
            self.assertEqual(len(exported["schedules"]), 1)

            res = await ufw_router.import_rules(
                rules=[],
                enable_after=False,
                disabled_rules=[],
                inactive_rules=[],
                schedules=exported["schedules"],
                if_match=None,
                user={"username": "admin", "role": "superadmin"},
            )
            self.assertEqual(res["disabled_imported"], 0)
            self.assertEqual(res["inactive_imported"], 0)
            self.assertEqual(res["schedules_imported"], 1)
            self.assertEqual(disabled_rules_service.load_disabled_rules(), [])
            self.assertEqual(inactive_rules_service.load_inactive_rules(), [])
            self.assertEqual(len(schedules_service.load_schedules()), 1)
