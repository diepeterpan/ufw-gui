"""Tests for IP/CIDR Aliases (Phase 1 of Section 9)."""

import os
import tempfile
import unittest
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import aliases_router, ufw_router
from backend.services import aliases_service, filesystem_service


@asynccontextmanager
async def _noop_lock():
    yield


class AliasesTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_patch = patch.object(filesystem_service, "DATA_DIR", self.tmp.name)
        self.data_patch.start()

    def tearDown(self):
        self.data_patch.stop()
        self.tmp.cleanup()

    def test_alias_crud_and_validation(self):
        created = aliases_service.upsert_alias(
            name="office-ips",
            entries=["192.168.1.10", "10.0.0.0/24", "192.168.1.10"],
            description="Office & VPN",
            create_only=True,
        )
        self.assertEqual(created["entries"], ["192.168.1.10", "10.0.0.0/24"])

        with self.assertRaises(HTTPException) as bad_name:
            aliases_service.upsert_alias(name="bad name!", entries=["1.2.3.4"])
        self.assertEqual(bad_name.exception.status_code, 400)

        with self.assertRaises(HTTPException) as bad_ip:
            aliases_service.upsert_alias(name="bad-ip", entries=["not-an-ip"])
        self.assertEqual(bad_ip.exception.status_code, 400)

        self.assertTrue(aliases_service.delete_alias("office-ips"))
        self.assertIsNone(aliases_service.get_alias("office-ips"))

    async def test_add_rule_expands_alias_with_tag_and_sync_updates_rules(self):
        aliases_service.upsert_alias(
            name="office-ips",
            entries=["192.168.1.10", "10.0.0.0/24"],
            create_only=True,
        )
        run_mock = AsyncMock(return_value="Rule added")
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch.object(ufw_router, "log_action"),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
        ):
            res = await ufw_router.add_rule(
                action="allow",
                port="22",
                proto="tcp",
                src_alias="office-ips",
                comment="SSH",
                user={"username": "admin", "role": "superadmin"},
            )
        self.assertEqual(res["expanded_count"], 2)
        self.assertEqual(run_mock.call_count, 2)
        self.assertIn("[src-alias:office-ips] SSH", " ".join(run_mock.call_args_list[0].args))

        # Now update alias to 1 entry and sync
        aliases_service.upsert_alias(
            name="office-ips",
            entries=["172.16.0.5"],
            update_only=True,
        )
        ufw_status = (
            "Status: active\n\n"
            "     To                         Action      From\n"
            "     --                         ------      ----\n"
            "[ 1] 22/tcp                     ALLOW IN    192.168.1.10               # [src-alias:office-ips] SSH\n"
            "[ 2] 22/tcp                     ALLOW IN    10.0.0.0/24                # [src-alias:office-ips] SSH\n"
        )
        sync_ufw = AsyncMock(return_value=ufw_status)
        with (
            patch.object(ufw_router, "run_ufw", sync_ufw),
            patch.object(aliases_router, "run_ufw", AsyncMock(return_value="OK")) as alias_run,
            patch.object(aliases_router, "log_action"),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
        ):
            sync_res = await aliases_router.sync_alias_rules(
                name="office-ips",
                user={"username": "admin", "role": "superadmin"},
            )
        self.assertEqual(sync_res, {"alias": "office-ips", "removed": 2, "added": 1})
        self.assertEqual(alias_run.call_args_list[0].args, ("--force", "delete", "2"))
        self.assertEqual(alias_run.call_args_list[1].args, ("--force", "delete", "1"))

    async def test_edit_rule_can_convert_existing_rule_to_alias(self):
        aliases_service.upsert_alias(
            name="office-ips",
            entries=["192.168.1.10", "10.0.0.0/24"],
            create_only=True,
        )
        run_mock = AsyncMock(return_value="Rule updated")
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch.object(ufw_router, "log_action"),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
        ):
            res = await ufw_router.edit_rule(
                rule_id="3",
                action="allow",
                port="22",
                proto="tcp",
                src_alias="office-ips",
                comment="SSH",
                user={"username": "admin", "role": "superadmin"},
            )
        self.assertEqual(res["expanded_count"], 2)
        self.assertEqual(run_mock.call_args_list[0].args, ("--force", "delete", "3"))
        self.assertEqual(run_mock.call_args_list[1].args[:2], ("insert", "3"))
        self.assertEqual(run_mock.call_args_list[2].args[:2], ("insert", "4"))

    async def test_delete_alias_strips_tag_brackets_and_keeps_alias_name_in_comment(self):
        aliases_service.upsert_alias(
            name="office-ips",
            entries=["192.168.1.10"],
            create_only=True,
        )
        ufw_status = (
            "Status: active\n\n"
            "     To                         Action      From\n"
            "     --                         ------      ----\n"
            "[ 1] 22/tcp                     ALLOW IN    192.168.1.10               # [src-alias:office-ips] SSH\n"
        )
        with (
            patch.object(ufw_router, "run_ufw", AsyncMock(return_value=ufw_status)),
            patch.object(aliases_router, "run_ufw", AsyncMock(return_value="OK")) as alias_run,
            patch.object(aliases_router, "log_action"),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
        ):
            res = await aliases_router.remove_alias(
                name="office-ips",
                user={"username": "admin", "role": "superadmin"},
            )
        self.assertEqual(res, {"deleted": True, "name": "office-ips", "updated_rules": 1})
        self.assertIsNone(aliases_service.get_alias("office-ips"))
        self.assertEqual(alias_run.call_args_list[0].args, ("--force", "delete", "1"))
        self.assertIn("office-ips SSH", " ".join(alias_run.call_args_list[1].args))
        self.assertNotIn("[src-alias:", " ".join(alias_run.call_args_list[1].args))
