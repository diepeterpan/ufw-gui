import asyncio
import json
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.routers.blocklists_router import router as blocklists_router
from backend.services import blocklists_service, filesystem_service, recovery_guard
from backend.services.auth_service import get_current_user


def test_resolve_feed_url_presets_and_validation():
    assert "spamhaus.org/drop/drop.txt" in blocklists_service.resolve_feed_url("spamhaus_drop", "", "")
    assert (
        blocklists_service.resolve_feed_url("geoip_country", "", "za")
        == "https://www.ipdeny.com/ipblocks/data/aggregated/za-aggregated.zone"
    )
    assert (
        blocklists_service.resolve_feed_url("custom", "https://example.com/list.txt", "")
        == "https://example.com/list.txt"
    )

    for bad_country in ("z", "usa", "12"):
        try:
            blocklists_service.resolve_feed_url("geoip_country", "", bad_country)
            assert False, f"Expected ValueError for {bad_country}"
        except ValueError:
            pass

    try:
        blocklists_service.resolve_feed_url("custom", "ftp://example.com/list.txt", "")
        assert False, "Expected ValueError for ftp://"
    except ValueError:
        pass


def test_parse_blocklist_entries_filters_comments_dupes_and_lan():
    raw = """
    ; Spamhaus DROP list
    # Another comment
    1.10.16.0/20 ; SBL256894
    1.10.16.0/20
    192.168.1.0/24
    10.0.0.5
    127.0.0.1
    172.16.0.0/12
    8.8.8.8
    2606:4700:4700::/48
    fe80::1
    not-an-ip
    """
    v4_protected, v6_protected, skipped = blocklists_service.parse_blocklist_entries(raw, protect_lan=True)
    assert v4_protected == ["1.10.16.0/20", "8.8.8.8/32"]
    assert v6_protected == ["2606:4700:4700::/48"]
    assert skipped == 5

    v4_raw, v6_raw, skipped_raw = blocklists_service.parse_blocklist_entries(raw, protect_lan=False)
    assert "192.168.1.0/24" in v4_raw
    assert "10.0.0.5/32" in v4_raw
    assert "127.0.0.1/32" in v4_raw
    assert "fe80::1/128" in v6_raw
    assert skipped_raw == 0


def test_ipset_names_for_feed():
    v4_name, v6_name = blocklists_service.ipset_names_for_feed("feed-1234567890abcdef")
    assert v4_name.startswith("ufw_bl_")
    assert v4_name.endswith("_v4")
    assert v6_name.startswith("ufw_bl_")
    assert v6_name.endswith("_v6")
    assert len(v4_name) <= 31
    assert len(v6_name) <= 31


def test_apply_ipset_entries_runs_restore_and_swap():
    calls = []

    async def fake_exec(args, stdin_text=None):
        calls.append((args, stdin_text))
        return 0, "", ""

    with (
        patch.object(blocklists_service.shutil, "which", return_value="/sbin/ipset"),
        patch.object(blocklists_service, "_run_sys_cmd", side_effect=fake_exec),
    ):
        ok = asyncio.run(
            blocklists_service.apply_ipset_entries(
                "ufw_bl_feedabc_v4",
                "inet",
                ["1.2.3.4", "5.6.7.0/24"],
            )
        )

    assert ok is True
    restore_calls = [c for c in calls if c[0][1] == "restore"]
    assert len(restore_calls) == 1
    assert "add ufw_bl_feedabc_v4_tmp 1.2.3.4" in restore_calls[0][1]
    assert any(c[0][1] == "swap" for c in calls)


def test_blocklists_router_crud_and_toggle(tmp_path, monkeypatch):
    sched_file = tmp_path / "rule_schedules.json"
    sched_file.write_text(json.dumps({"schedules": []}), encoding="utf-8")

    @asynccontextmanager
    async def _noop_lock():
        yield

    monkeypatch.setattr(filesystem_service, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(recovery_guard, "recovery_state_lock", _noop_lock)
    monkeypatch.setattr(recovery_guard, "has_unresolved_recovery_marker", lambda: False)
    monkeypatch.setattr("backend.routers.blocklists_router.log_action", lambda *a, **kw: None)
    monkeypatch.setattr(blocklists_service, "reconcile_blocklist_iptables", AsyncMock(return_value=None))
    monkeypatch.setattr(
        "backend.routers.blocklists_router.reconcile_blocklist_iptables",
        AsyncMock(return_value=None),
    )

    test_app = FastAPI()
    test_app.include_router(blocklists_router)
    test_app.dependency_overrides[get_current_user] = lambda: {"username": "admin", "role": "superadmin"}
    client = TestClient(test_app)
    res = client.get("/api/blocklists/presets")
    assert res.status_code == 200
    assert any(p["id"] == "spamhaus_drop" for p in res.json()["presets"])

    create_feed = client.post(
        "/api/blocklists/feeds",
        json={
            "name": "spamhaus",
            "preset": "spamhaus_drop",
            "refresh_hours": 24,
            "protect_lan": True,
            "enabled": True,
            "sync_now": False,
        },
    )
    assert create_feed.status_code == 200
    feed_id = create_feed.json()["feed"]["id"]

    create_rule = client.post(
        "/api/blocklists/rules",
        json={
            "feed_id": feed_id,
            "direction": "in",
            "action": "drop",
            "interface": "eth0",
            "log_mode": "none",
            "schedule_id": None,
            "enabled": True,
            "comment": "Drop Spamhaus DROP",
        },
    )
    assert create_rule.status_code == 200
    rule_id = create_rule.json()["rule"]["id"]

    listing = client.get("/api/blocklists")
    assert listing.status_code == 200
    data = listing.json()
    assert len(data["feeds"]) == 1
    assert len(data["rules"]) == 1
    assert data["rules"][0]["feed_name"] == "spamhaus"
    assert data["rules"][0]["effective_active"] is True

    toggled = client.post(f"/api/blocklists/rules/{rule_id}/toggle")
    assert toggled.status_code == 200
    assert toggled.json()["rule"]["enabled"] is False

    deleted = client.delete(f"/api/blocklists/rules/{rule_id}")
    assert deleted.status_code == 200
    assert client.get("/api/blocklists").json()["rules"] == []
