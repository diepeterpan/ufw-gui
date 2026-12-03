"""Tests for env-gated in-memory API performance metrics."""

import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import admin_router
from backend.services import metrics_service


class ApiMetricsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        metrics_service.register_known_routes([])
        metrics_service.reset_metrics()

    def test_env_flag_gating(self):
        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": ""}, clear=False):
            self.assertFalse(metrics_service.is_metrics_enabled())
        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "false"}, clear=False):
            self.assertFalse(metrics_service.is_metrics_enabled())
        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "true"}, clear=False):
            self.assertTrue(metrics_service.is_metrics_enabled())
        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "1"}, clear=False):
            self.assertTrue(metrics_service.is_metrics_enabled())

    def test_record_and_snapshot_aggregation_and_reset(self):
        metrics_service.record_request(
            method="GET",
            path="/api/rules",
            status_code=200,
            elapsed_ms=12.5,
            cpu_ms=2.0,
            children_cpu_ms=5.5,
            rchar_delta=1024,
            wchar_delta=256,
            read_bytes_delta=0,
            write_bytes_delta=0,
        )
        metrics_service.record_request(
            method="GET",
            path="/api/rules",
            status_code=500,
            elapsed_ms=37.5,
            cpu_ms=4.0,
            children_cpu_ms=10.5,
            rchar_delta=2048,
            wchar_delta=512,
            read_bytes_delta=4096,
            write_bytes_delta=0,
        )

        snapshot = metrics_service.get_metrics_snapshot()
        self.assertTrue(snapshot["enabled"])
        self.assertEqual(snapshot["total_calls"], 2)
        self.assertEqual(len(snapshot["endpoints"]), 1)

        ep = snapshot["endpoints"][0]
        self.assertEqual(ep["method"], "GET")
        self.assertEqual(ep["path"], "/api/rules")
        self.assertEqual(ep["calls"], 2)
        self.assertEqual(ep["errors_4xx"], 0)
        self.assertEqual(ep["errors_5xx"], 1)
        self.assertEqual(ep["avg_elapsed_ms"], 25.0)
        self.assertEqual(ep["min_elapsed_ms"], 12.5)
        self.assertEqual(ep["max_elapsed_ms"], 37.5)
        self.assertEqual(ep["total_cpu_ms"], 6.0)
        self.assertEqual(ep["total_children_cpu_ms"], 16.0)
        self.assertEqual(ep["total_rchar"], 3072)
        self.assertEqual(ep["total_wchar"], 768)
        self.assertEqual(ep["total_read_bytes"], 4096)

        metrics_service.reset_metrics()
        after_reset = metrics_service.get_metrics_snapshot()
        self.assertEqual(after_reset["total_calls"], 0)
        self.assertEqual(after_reset["endpoints"], [])

    async def test_admin_endpoint_requires_superadmin_and_env_flag(self):
        with self.assertRaises(HTTPException) as non_super:
            await admin_router.get_api_metrics(user={"username": "op", "role": "admin"})
        self.assertEqual(non_super.exception.status_code, 403)

        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "false"}, clear=False):
            with self.assertRaises(HTTPException) as disabled_exc:
                await admin_router.get_api_metrics(user={"username": "root", "role": "superadmin"})
            self.assertEqual(disabled_exc.exception.status_code, 404)

        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "true"}, clear=False):
            res = await admin_router.get_api_metrics(user={"username": "root", "role": "superadmin"})
            self.assertTrue(res["enabled"])
            self.assertIn("process", res)
            self.assertIn("endpoints", res)

            reset_res = await admin_router.reset_api_metrics(
                user={"username": "root", "role": "superadmin"}
            )
            self.assertEqual(reset_res, {"status": "reset"})

    async def test_track_background_task_records_only_when_enabled(self):
        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "false"}, clear=False):
            async with metrics_service.track_background_task("log_parser"):
                pass
        self.assertEqual(metrics_service.get_metrics_snapshot()["total_calls"], 0)

        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "true"}, clear=False):
            async with metrics_service.track_background_task("log_parser"):
                pass
        snap = metrics_service.get_metrics_snapshot()
        self.assertEqual(snap["total_calls"], 1)
        self.assertEqual(snap["endpoints"][0]["method"], "BG_TASK")
        self.assertEqual(snap["endpoints"][0]["path"], "log_parser")

    def test_known_routes_and_subprocess_metrics(self):
        metrics_service.register_known_routes([("GET", "/api/rules/hits"), ("POST", "/api/connections/refresh")])
        with patch.dict(os.environ, {"UFW_GUI_ENABLE_METRICS": "true"}, clear=False):
            metrics_service.record_subprocess("/usr/sbin/ufw", 14.5, failed=False)
            metrics_service.record_subprocess("ss", 3.2, failed=True)

        snap = metrics_service.get_metrics_snapshot()
        paths = {(ep["method"], ep["path"]): ep["calls"] for ep in snap["endpoints"]}
        self.assertEqual(paths[("GET", "/api/rules/hits")], 0)
        self.assertEqual(paths[("POST", "/api/connections/refresh")], 0)
        self.assertEqual(len(snap["subprocesses"]), 2)
        self.assertEqual(snap["subprocesses"][0]["binary"], "ufw")
        self.assertEqual(snap["subprocesses"][0]["calls"], 1)

        metrics_service.reset_metrics()
        after = metrics_service.get_metrics_snapshot()
        self.assertEqual(len(after["endpoints"]), 2)
        self.assertEqual(after["subprocesses"], [])
