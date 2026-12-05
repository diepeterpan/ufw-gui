import asyncio
import os
import tempfile
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers.compliance_router import router as compliance_router
from backend.services import (
    blocklists_service,
    compliance_service,
    database_service,
    disabled_rules_service,
    filesystem_service,
    inactive_rules_service,
    port_scanner_service,
    schedules_service,
    system_diagnostics,
)
from backend.services.auth_service import get_current_user


def _setup_temp_env(tmpdir: str, monkeypatch):
    monkeypatch.setattr(filesystem_service, "DATA_DIR", tmpdir)
    db_path = os.path.join(tmpdir, "ufw_gui.db")
    monkeypatch.setattr(database_service, "DB_FILE", db_path)
    database_service.bootstrap_database() if hasattr(database_service, "bootstrap_database") else None
    if not os.path.exists(db_path):
        import sqlite3
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, username TEXT, action TEXT, details TEXT)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS stats (id INTEGER PRIMARY KEY AUTOINCREMENT, hour TEXT, blocks INTEGER)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT, role TEXT, disabled INTEGER DEFAULT 0)"
            )
    monkeypatch.setattr(database_service, "get_stats_last_24h", lambda: [])
    monkeypatch.setattr(database_service, "get_audit_logs", lambda limit=15: [])
    monkeypatch.setattr(database_service, "log_action", lambda *a, **kw: None)
    monkeypatch.setattr(disabled_rules_service, "load_disabled_rules", lambda: [])
    monkeypatch.setattr(inactive_rules_service, "load_inactive_rules", lambda: [])
    monkeypatch.setattr(schedules_service, "load_schedules", lambda: [])
    monkeypatch.setattr(blocklists_service, "load_blocklists_state", lambda: {"feeds": [], "rules": []})
    monkeypatch.setattr(blocklists_service, "get_blocklist_rule_hits", AsyncMock(return_value={}))
    monkeypatch.setattr(system_diagnostics, "collect_diagnostics", lambda: {"ufw": {"ipv6_config": "yes", "ipv6_kernel": True}})
    monkeypatch.setattr(port_scanner_service, "get_listening_ports", AsyncMock(return_value={"ports": []}))


def test_host_uptime_formatting():
    up = compliance_service.get_host_uptime()
    assert "seconds" in up
    assert "human" in up


def test_compliance_archive_missing_and_tampered_detection(tmp_path, monkeypatch):
    _setup_temp_env(str(tmp_path), monkeypatch)

    fake_sys = AsyncMock(
        return_value={
            "ufw": {
                "status": "active",
                "version": "0.36.2",
                "logging": "low",
                "defaults": {"incoming": "deny", "outgoing": "allow", "routed": "deny"},
            }
        }
    )
    fake_rules = AsyncMock(
        return_value={
            "rules": [{"id": "1", "to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": ""}],
            "rules_hash": "abc",
        }
    )
    fake_hits = AsyncMock(return_value={"hits": {"1": {"packets": 0, "bytes": 0}}})

    with (
        patch("backend.routers.ufw_router.get_system_info", fake_sys),
        patch("backend.routers.ufw_router.get_rules", fake_rules),
        patch("backend.routers.ufw_router.get_rules_hits", fake_hits),
    ):
        rec1 = asyncio.run(
            compliance_service.generate_and_archive_report(
                generated_by="admin",
                app_version="2.9.0",
                stale_days=30,
            )
        )
        assert rec1["status"] == "available"
        pdf_path = os.path.join(str(tmp_path), "reports", rec1["filename"])
        assert os.path.isfile(pdf_path)
        with open(pdf_path, "rb") as fh:
            assert fh.read(4) == b"%PDF"

        # Verify archive passes when intact
        arch_ok = compliance_service.verify_report_archive()
        assert arch_ok["integrity_ok"] is True

        # Remove the archived file -> next snapshot & archive must report it missing!
        os.unlink(pdf_path)
        arch_missing = compliance_service.verify_report_archive()
        assert arch_missing["integrity_ok"] is False
        assert arch_missing["missing_or_tampered"][0]["status"] == "missing"

        snap = asyncio.run(compliance_service.build_compliance_snapshot(stale_days=30))
        assert snap["archive"]["integrity_ok"] is False
        assert any("Missing or Modified" in f["title"] for f in snap["findings"])


def test_compliance_router_endpoints(tmp_path, monkeypatch):
    _setup_temp_env(str(tmp_path), monkeypatch)
    fake_sys = AsyncMock(
        return_value={
            "ufw": {
                "status": "active",
                "version": "0.36.2",
                "logging": "low",
                "defaults": {"incoming": "deny", "outgoing": "allow", "routed": "deny"},
            }
        }
    )
    fake_rules = AsyncMock(return_value={"rules": [], "rules_hash": "h"})
    fake_hits = AsyncMock(return_value={"hits": {}})

    app = FastAPI()
    app.version = "2.9.0"
    app.include_router(compliance_router)
    app.dependency_overrides[get_current_user] = lambda: {"username": "viewer", "role": "admin"}

    with (
        patch("backend.routers.ufw_router.get_system_info", fake_sys),
        patch("backend.routers.ufw_router.get_rules", fake_rules),
        patch("backend.routers.ufw_router.get_rules_hits", fake_hits),
    ):
        client = TestClient(app)
        forbidden = client.get("/api/compliance/report?stale_days=30")
        assert forbidden.status_code == 403

        app.dependency_overrides[get_current_user] = lambda: {"username": "super", "role": "superadmin"}
        res = client.get("/api/compliance/report?stale_days=30")
        assert res.status_code == 200
        assert res.json()["posture_score"] == 100

        gen = client.post("/api/compliance/reports/generate?stale_days=30")
        assert gen.status_code == 200
        rep_id = gen.json()["report"]["id"]

        dl = client.get(f"/api/compliance/reports/{rep_id}/download")
        assert dl.status_code == 200
        assert dl.content.startswith(b"%PDF")

        deleted = client.delete(f"/api/compliance/reports/{rep_id}")
        assert deleted.status_code == 200
        assert client.get("/api/compliance/reports").json()["reports"] == []
