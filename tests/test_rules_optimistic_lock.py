"""Tests for optimistic concurrency control (If-Match / rules_hash) on positional UFW rules."""

import os
import unittest
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import ufw_router

_SAMPLE_UFW_STATUS = (
    "Status: active\n\n"
    "     To                         Action      From\n"
    "     --                         ------      ----\n"
    "[ 1] 22/tcp                     ALLOW IN    Anywhere\n"
    "[ 2] 80/tcp                     ALLOW IN    Anywhere\n"
)


@asynccontextmanager
async def _noop_lock():
    yield


class RulesOptimisticLockTests(unittest.IsolatedAsyncioTestCase):
    async def test_get_rules_returns_deterministic_rules_hash(self):
        with patch.object(ufw_router, "run_ufw", AsyncMock(return_value=_SAMPLE_UFW_STATUS)):
            first = await ufw_router.get_rules(user={"username": "admin", "role": "superadmin"})
            second = await ufw_router.get_rules(user={"username": "admin", "role": "superadmin"})

        self.assertEqual(len(first["rules"]), 2)
        self.assertTrue(first["rules_hash"])
        self.assertEqual(first["rules_hash"], second["rules_hash"])

    async def test_stale_if_match_rejects_delete_edit_move_import_with_409(self):
        run_mock = AsyncMock(return_value=_SAMPLE_UFW_STATUS)
        with (
            patch.object(ufw_router, "run_ufw", run_mock),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
        ):
            # Delete with stale hash -> 409 before any --force delete runs
            with self.assertRaises(HTTPException) as del_exc:
                await ufw_router.delete_rule(
                    rule_id="1",
                    if_match="stale-hash",
                    user={"username": "admin", "role": "superadmin"},
                )
            self.assertEqual(del_exc.exception.status_code, 409)
            self.assertIn("rules_conflict", del_exc.exception.detail)

            # Edit with stale hash -> 409
            with self.assertRaises(HTTPException) as edit_exc:
                await ufw_router.edit_rule(
                    rule_id="1",
                    action="allow",
                    port="22",
                    proto="tcp",
                    if_match="stale-hash",
                    user={"username": "admin", "role": "superadmin"},
                )
            self.assertEqual(edit_exc.exception.status_code, 409)

            # Move with stale hash -> 409
            with self.assertRaises(HTTPException) as move_exc:
                await ufw_router.move_rule(
                    rule_id="1",
                    target_id=2,
                    if_match="stale-hash",
                    user={"username": "admin", "role": "superadmin"},
                )
            self.assertEqual(move_exc.exception.status_code, 409)

            # Import with stale hash -> 409
            with self.assertRaises(HTTPException) as import_exc:
                await ufw_router.import_rules(
                    rules=[{"action": "allow", "port": "22", "proto": "tcp"}],
                    enable_after=False,
                    if_match="stale-hash",
                    user={"username": "admin", "role": "superadmin"},
                )
            self.assertEqual(import_exc.exception.status_code, 409)

        # Ensure only read-only `status numbered` ran, never `delete`, `insert`, or `reset`
        for call in run_mock.call_args_list:
            self.assertEqual(call.args, ("status", "numbered"))

    async def test_matching_if_match_allows_delete(self):
        with (
            patch.object(ufw_router, "run_ufw", AsyncMock(return_value=_SAMPLE_UFW_STATUS)) as run_mock,
            patch.object(ufw_router, "log_action"),
            patch("backend.services.recovery_guard.recovery_state_lock", _noop_lock),
            patch("backend.services.recovery_guard.has_unresolved_recovery_marker", return_value=False),
        ):
            current = await ufw_router.get_rules(user={"username": "admin", "role": "superadmin"})
            await ufw_router.delete_rule(
                rule_id="1",
                if_match=current["rules_hash"],
                user={"username": "admin", "role": "superadmin"},
            )
        self.assertEqual(run_mock.call_args_list[-1].args, ("--force", "delete", "1"))
