"""Unit tests for UFW rule comments, editing, and inactive-mode listing."""

import os
from unittest.mock import AsyncMock, patch

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-secret-key-for-unit-tests-1234567890")

import pytest
from fastapi import HTTPException

from backend.routers import ufw_router
from backend.utils.validators import validate_args


def test_validate_args_allows_spaces_in_comments():
    args = ["allow", "from", "192.168.1.0/24", "to", "any", "port", "22", "comment", "SSH Access"]
    assert validate_args(args) == args


@pytest.mark.anyio
async def test_get_rules_parses_comments_when_active():
    sample = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 22/tcp                     ALLOW IN    192.168.4.0/24             # SSH Access\n"
        "[ 2] 80                         ALLOW IN    Anywhere\n"
    )
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=sample)):
        res = await ufw_router.get_rules(user={"username": "admin"})

    assert len(res["rules"]) == 2
    assert res["rules"][0]["id"] == "1"
    assert res["rules"][0]["to"] == "22/tcp"
    assert res["rules"][0]["from"] == "192.168.4.0/24"
    assert res["rules"][0]["comment"] == "SSH Access"
    assert res["rules"][1]["comment"] == ""


@pytest.mark.anyio
async def test_get_rules_falls_back_to_show_added_when_inactive():
    added_sample = (
        "Added user rules (see 'ufw status' for running firewall):\n"
        "ufw allow 22/tcp comment 'SSH Access'\n"
        "ufw deny from 10.0.0.5 to any port 80 proto tcp\n"
    )
    mock_run = AsyncMock(side_effect=["Status: inactive\n", added_sample])
    with patch("backend.routers.ufw_router.run_ufw", new=mock_run):
        res = await ufw_router.get_rules(user={"username": "admin"})

    assert len(res["rules"]) == 2
    assert res["rules"][0] == {
        "id": "1",
        "to": "22/tcp",
        "action": "ALLOW IN",
        "from": "Anywhere",
        "interface": "",
        "in_interface": "",
        "out_interface": "",
        "log_mode": "",
        "comment": "SSH Access",
        "raw": "ufw allow 22/tcp comment 'SSH Access'",
    }
    assert res["rules"][1]["id"] == "2"
    assert res["rules"][1]["action"] == "DENY IN"
    assert res["rules"][1]["from"] == "10.0.0.5"
    assert res["rules"][1]["to"] == "80/tcp"


@pytest.mark.anyio
async def test_add_rule_passes_comment():
    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="22",
            proto="tcp",
            ip="",
            comment="SSH Access",
            user={"username": "admin"},
        )

    assert res["result"] == "Rule added"
    mock_run.assert_awaited_once_with("allow", "22/tcp", "comment", "SSH Access")


@pytest.mark.anyio
async def test_add_rule_rejects_invalid_comment():
    with pytest.raises(HTTPException) as exc:
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="22",
            proto="tcp",
            ip="",
            comment="bad\ncomment",
            user={"username": "admin"},
        )
    assert exc.value.status_code == 400


@pytest.mark.anyio
async def test_edit_rule_deletes_then_inserts_at_position():
    mock_run = AsyncMock(side_effect=["Rule deleted", "Rule inserted"])
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.edit_rule.__wrapped__(
            rule_id="2",
            action="allow",
            port="80",
            proto="",
            ip="10.0.0.0/8",
            comment="HTTP Access",
            user={"username": "admin"},
        )

    assert res["result"] == "Rule inserted"
    assert mock_run.await_args_list[0].args == ("--force", "delete", "2")
    assert mock_run.await_args_list[1].args == (
        "insert",
        "2",
        "allow",
        "from",
        "10.0.0.0/8",
        "to",
        "any",
        "port",
        "80",
        "comment",
        "HTTP Access",
    )


@pytest.mark.anyio
async def test_edit_rule_appends_when_insert_fails_on_last_rule():
    mock_run = AsyncMock(
        side_effect=[
            "Rule deleted",
            HTTPException(status_code=500, detail="Invalid position"),
            "Rule added",
        ]
    )
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.edit_rule.__wrapped__(
            rule_id="2",
            action="allow",
            port="80",
            proto="",
            ip="",
            comment="",
            user={"username": "admin"},
        )

    assert res["result"] == "Rule added"
    assert mock_run.await_args_list[2].args == ("allow", "80")


@pytest.mark.anyio
async def test_edit_rule_with_ip_and_any_proto_falls_back_to_append():
    mock_run = AsyncMock(
        side_effect=[
            "Rule deleted",
            HTTPException(status_code=500, detail="Invalid position"),
            "Rule added",
        ]
    )
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.edit_rule.__wrapped__(
            rule_id="2",
            action="allow",
            port="80",
            proto="",
            ip="10.0.0.0/8",
            comment="HTTP Access",
            user={"username": "admin"},
        )

    assert res["result"] == "Rule added"
    assert mock_run.await_args_list[2].args == (
        "allow",
        "from",
        "10.0.0.0/8",
        "to",
        "any",
        "port",
        "80",
        "comment",
        "HTTP Access",
    )


@pytest.mark.anyio
async def test_get_ufw_logs_uses_rsyslog_when_file_exists():
    from backend.routers import logs_router

    sample = [
        "Nov 30 12:00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=5.6.7.8 PROTO=UDP DPT=53\n"
    ]
    with (
        patch("backend.routers.logs_router.os.path.exists", return_value=True),
        patch("backend.routers.logs_router._read_log_lines", return_value=sample),
    ):
        res = await logs_router.get_ufw_logs(user={"username": "admin"})

    assert res["source"] == "rsyslog"
    assert len(res["logs"]) == 1
    assert res["logs"][0]["src"] == "5.6.7.8"


@pytest.mark.anyio
async def test_get_and_set_logging_level():
    with patch(
        "backend.routers.ufw_router.run_ufw",
        new=AsyncMock(return_value="Status: active\nLogging: on (medium)\n"),
    ):
        res = await ufw_router.get_logging_status(user={"username": "admin"})
    assert res == {"enabled": True, "level": "medium"}

    mock_run = AsyncMock(return_value="Logging enabled")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.set_logging_level.__wrapped__(
            level="high", user={"username": "admin", "role": "superadmin"}
        )
    assert res["level"] == "high"
    mock_run.assert_awaited_once_with("logging", "high")


@pytest.mark.anyio
async def test_get_ufw_logs_falls_back_to_dmesg():
    from backend.routers import logs_router

    sample = [
        "[Mon Nov 30 13:00:00 2026] [UFW BLOCK] IN=eth0 SRC=9.8.7.6 PROTO=TCP DPT=9999"
    ]
    with (
        patch("backend.routers.logs_router.os.path.exists", return_value=False),
        patch("backend.routers.logs_router._read_dmesg_lines", new=AsyncMock(return_value=sample)),
    ):
        res = await logs_router.get_ufw_logs(user={"username": "admin"})

    assert res["source"] == "dmesg"
    assert len(res["logs"]) == 1
    assert res["logs"][0]["src"] == "9.8.7.6"


@pytest.mark.anyio
async def test_export_and_import_rules():
    sample_status = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 22/tcp                     ALLOW IN    192.168.1.0/24             # SSH\n"
    )
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=sample_status)):
        exported = await ufw_router.export_rules(user={"username": "admin"})

    assert exported["rules"] == [
        {
            "action": "allow",
            "port": "22",
            "proto": "tcp",
            "ip": "192.168.1.0/24",
            "src_ip": "192.168.1.0/24",
            "src_port": "",
            "dst_ip": "",
            "interface": "",
            "in_interface": "",
            "out_interface": "",
            "comment": "SSH",
            "app": "",
            "direction": "in",
            "log_mode": "",
        }
    ]

    mock_run = AsyncMock(return_value="OK")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.import_rules.__wrapped__(
            rules=exported["rules"],
            enable_after=True,
            user={"username": "admin", "role": "superadmin"},
        )

    assert res == {"imported": 1, "enabled": True}
    assert mock_run.await_args_list[0].args == ("--force", "reset")
    assert mock_run.await_args_list[1].args == (
        "allow",
        "from",
        "192.168.1.0/24",
        "to",
        "any",
        "port",
        "22",
        "proto",
        "tcp",
        "comment",
        "SSH",
    )
    assert mock_run.await_args_list[2].args == ("--force", "enable")


@pytest.mark.anyio
async def test_get_ufw_logs_parses_iso8601_rsyslog_timestamp():
    from backend.routers import logs_router

    sample = [
        "2026-11-30T14:25:01.123456+02:00 host kernel: [UFW BLOCK] IN=eth0 SRC=10.0.0.200 PROTO=2\n"
    ]
    with (
        patch("backend.routers.logs_router.os.path.exists", return_value=True),
        patch("backend.routers.logs_router._read_log_lines", return_value=sample),
    ):
        res = await logs_router.get_ufw_logs(user={"username": "admin"})

    assert res["source"] == "rsyslog"
    assert res["logs"][0]["time"] == "2026-11-30T14:25:01.123456+02:00"


@pytest.mark.anyio
async def test_get_ufw_logs_maps_proto_and_extracts_dst():
    from backend.routers import logs_router

    sample = [
        "2026-11-30T14:31:15.409249+02:00 host kernel: [UFW BLOCK] IN=enp2s0 SRC=10.0.0.71 DST=224.0.0.251 PROTO=2\n"
    ]
    with (
        patch("backend.routers.logs_router.os.path.exists", return_value=True),
        patch("backend.routers.logs_router._read_log_lines", return_value=sample),
    ):
        res = await logs_router.get_ufw_logs(user={"username": "admin"})

    assert res["logs"][0]["proto"] == "IGMP"
    assert res["logs"][0]["dst"] == "224.0.0.251"
    assert res["logs"][0]["port"] == "-"


def test_validate_args_allows_parentheses_in_comments():
    args = ["allow", "631/tcp", "comment", "CUPS (Common UNIX Printing System)"]
    assert validate_args(args) == args


@pytest.mark.anyio
async def test_edit_rule_does_not_delete_when_validation_fails():
    mock_run = AsyncMock()
    with patch("backend.routers.ufw_router.run_ufw", new=mock_run):
        with pytest.raises(HTTPException) as exc:
            await ufw_router.edit_rule.__wrapped__(
                rule_id="1",
                action="allow",
                port="631",
                proto="tcp",
                ip="",
                comment="bad\ncomment",
                user={"username": "admin"},
            )
    assert exc.value.status_code == 400
    assert "control characters" in exc.value.detail
    mock_run.assert_not_awaited()


@pytest.mark.anyio
async def test_move_rule_up_and_bounds():
    sample_status = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH\n"
        "[ 2] 80/tcp                     ALLOW IN    Anywhere                   # HTTP\n"
    )
    mock_run = AsyncMock(side_effect=[sample_status, "Rule deleted", "Rule inserted"])
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.move_rule.__wrapped__(
            rule_id="2", direction="up", user={"username": "admin"}
        )

    assert res["result"] == "Rule inserted"
    assert mock_run.await_args_list[1].args == ("--force", "delete", "2")
    assert mock_run.await_args_list[2].args == ("insert", "1", "allow", "80/tcp", "comment", "HTTP")

    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=sample_status)):
        with pytest.raises(HTTPException) as exc:
            await ufw_router.move_rule.__wrapped__(
                rule_id="1", direction="up", user={"username": "admin"}
            )
        assert exc.value.status_code == 400


@pytest.mark.anyio
async def test_move_rule_target_id_and_preserves_extended_fields():
    sample_status = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH\n"
        "[ 2] 80/tcp                     ALLOW IN    Anywhere                   # HTTP\n"
        "[ 3] 443/tcp                    ALLOW IN    Anywhere                   # HTTPS\n"
        "[ 4] 8080/tcp on eth0           ALLOW FWD   10.0.0.5                   # Forwarded\n"
    )
    mock_run = AsyncMock(side_effect=[sample_status, "Rule deleted", "Rule inserted"])
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.move_rule.__wrapped__(
            rule_id="4", target_id=2, user={"username": "admin"}
        )

    assert res["result"] == "Rule inserted"
    assert mock_run.await_args_list[1].args == ("--force", "delete", "4")
    assert mock_run.await_args_list[2].args == (
        "insert",
        "2",
        "route",
        "allow",
        "out",
        "on",
        "eth0",
        "from",
        "10.0.0.5",
        "to",
        "any",
        "port",
        "8080",
        "proto",
        "tcp",
        "comment",
        "Forwarded",
    )

    mock_down = AsyncMock(side_effect=[sample_status, "Rule deleted", "Rule inserted"])
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_down),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res_down = await ufw_router.move_rule.__wrapped__(
            rule_id="1", target_id=3, user={"username": "admin"}
        )

    assert res_down["result"] == "Rule inserted"
    assert mock_down.await_args_list[1].args == ("--force", "delete", "1")
    assert mock_down.await_args_list[2].args == ("insert", "3", "allow", "22/tcp", "comment", "SSH")

    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=sample_status)):
        for bad_target in (0, 5, 2):
            with pytest.raises(HTTPException) as exc:
                await ufw_router.move_rule.__wrapped__(
                    rule_id="2", target_id=bad_target, user={"username": "admin"}
                )
            assert exc.value.status_code == 400


def test_validate_args_allows_special_chars_in_comments():
    args = ["allow", "80,443/tcp", "comment", "Web & API @ prod = v2!"]
    assert validate_args(args) == args


@pytest.mark.anyio
async def test_add_rule_rejects_empty_rule_and_range_without_proto():
    with pytest.raises(HTTPException) as exc:
        await ufw_router.add_rule.__wrapped__(
            action="allow", port="", proto="", ip="", comment="", user={"username": "admin"}
        )
    assert exc.value.status_code == 400
    assert "Specify a Service, Source/Destination IP, Source/Destination Port, or Interface" in exc.value.detail

    with pytest.raises(HTTPException) as exc2:
        await ufw_router.add_rule.__wrapped__(
            action="allow", port="80,443", proto="", ip="", comment="", user={"username": "admin"}
        )
    assert exc2.value.status_code == 400
    assert "protocol (TCP or UDP) is required" in exc2.value.detail


@pytest.mark.anyio
async def test_get_system_info_parses_ufw():
    ufw_ver = "ufw 0.36.2\nCopyright 2008-2023 Canonical Ltd."
    ufw_verbose = (
        "Status: active\n"
        "Logging: on (low)\n"
        "Default: deny (incoming), allow (outgoing), deny (routed)\n"
    )
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(side_effect=[ufw_ver, ufw_verbose])):
        res = await ufw_router.get_system_info(user={"username": "admin"})

    assert res["ufw"]["version"] == "ufw 0.36.2"
    assert res["ufw"]["status"] == "active"
    assert res["ufw"]["logging"] == "on (low)"
    assert res["ufw"]["defaults"] == {"incoming": "deny", "outgoing": "allow", "routed": "deny"}


@pytest.mark.anyio
async def test_telegram_toggle_and_test_endpoint():
    from backend.routers import admin_router

    # Enabling without token/chat_id raises 400 with friendly message
    with patch("backend.routers.admin_router.load_config", return_value={}):
        with pytest.raises(HTTPException) as exc:
            await admin_router.save_settings(
                data=admin_router.SettingsSchema(tg_enabled=True, tg_token="", tg_chat_id=""),
                user={"role": "superadmin"},
            )
    assert exc.value.status_code == 400
    assert "Bot Token and Chat ID" in exc.value.detail

    # Test endpoint sends message using typed-in values
    mock_resp = type("Resp", (), {"ok": True})()
    with (
        patch("backend.routers.admin_router.load_config", return_value={}),
        patch("requests.post", return_value=mock_resp) as mock_post,
    ):
        res = await admin_router.test_telegram(
            data=admin_router.SettingsSchema(tg_token="tok123", tg_chat_id="chat456"),
            user={"role": "superadmin"},
        )
    assert res["status"] == "success"
    mock_post.assert_called_once()


def test_check_intrusion_spike():
    from backend.services.log_parser_service import check_intrusion_spike

    assert check_intrusion_spike(0, 20, 25) is False
    assert check_intrusion_spike(4, 6, 25) is False    # +50% but < min_delta (10)
    assert check_intrusion_spike(10, 12, 25) is False  # +20% <= 25%
    assert check_intrusion_spike(10, 20, 25) is True   # +100% > 25% and >= 10 delta


@pytest.mark.anyio
async def test_get_apps_and_add_app_profile_rule():
    app_list_out = "Available applications:\n  OpenSSH\n  Nginx Full\n"
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=app_list_out)):
        res = await ufw_router.get_apps(user={"username": "admin"})
    assert res["apps"] == ["OpenSSH", "Nginx Full"]

    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="",
            proto="",
            ip="10.0.0.0/8",
            comment="SSH profile",
            app="OpenSSH",
            user={"username": "admin"},
        )
    assert res["result"] == "Rule added"
    mock_run.assert_awaited_once_with(
        "allow", "from", "10.0.0.0/8", "to", "any", "app", "OpenSSH", "comment", "SSH profile"
    )


@pytest.mark.anyio
async def test_add_outgoing_and_limit_rules():
    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="443",
            proto="tcp",
            ip="1.2.3.4",
            comment="HTTPS out",
            app="",
            direction="out",
            user={"username": "admin"},
        )
        await ufw_router.add_rule.__wrapped__(
            action="limit",
            port="22",
            proto="tcp",
            ip="",
            comment="SSH rate limit",
            app="",
            direction="in",
            user={"username": "admin"},
        )

    assert mock_run.await_args_list[0].args == (
        "allow", "out", "to", "1.2.3.4", "port", "443", "proto", "tcp", "comment", "HTTPS out"
    )
    assert mock_run.await_args_list[1].args == (
        "limit", "22/tcp", "comment", "SSH rate limit"
    )


@pytest.mark.anyio
async def test_reset_firewall_calls_ufw_force_reset():
    mock_run = AsyncMock(return_value="Resetting all rules to installed defaults.")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.reset_firewall.__wrapped__(user={"username": "admin", "role": "superadmin"})
    assert "Resetting" in res["result"]
    mock_run.assert_awaited_once_with("--force", "reset")


def test_parse_added_rules_handles_outgoing_and_profiles():
    sample = (
        "Added user rules (see 'ufw status' for running firewall):\n"
        "ufw deny out 80/tcp comment 'Block HTTP Out'\n"
        "ufw allow out to 1.2.3.4 port 443 proto tcp comment 'HTTPS dest'\n"
        "ufw allow 'Nginx Full'\n"
    )
    rules = ufw_router._parse_added_rules(sample)
    assert len(rules) == 3
    assert rules[0]["action"] == "DENY OUT"
    assert rules[0]["to"] == "80/tcp"
    assert rules[0]["from"] == "Anywhere"
    assert rules[0]["comment"] == "Block HTTP Out"

    assert rules[1]["action"] == "ALLOW OUT"
    assert rules[1]["to"] == "1.2.3.4 443/tcp"
    assert rules[1]["from"] == "Anywhere"
    assert rules[1]["comment"] == "HTTPS dest"

    assert rules[2]["action"] == "ALLOW IN"
    assert rules[2]["to"] == "Nginx Full"


def test_rule_to_export_dict_handles_outgoing_dest_ip():
    exported = ufw_router._rule_to_export_dict(
        {"action": "ALLOW OUT", "to": "1.2.3.4 443/tcp", "from": "Anywhere", "comment": "HTTPS"}
    )
    assert exported == {
        "action": "allow",
        "port": "443",
        "proto": "tcp",
        "ip": "1.2.3.4",
        "src_ip": "",
        "src_port": "",
        "dst_ip": "1.2.3.4",
        "interface": "",
        "in_interface": "",
        "out_interface": "",
        "comment": "HTTPS",
        "app": "",
        "direction": "out",
        "log_mode": "",
    }

    exported_ip_only = ufw_router._rule_to_export_dict(
        {"action": "DENY OUT", "to": "10.0.0.5", "from": "Anywhere", "comment": ""}
    )
    assert exported_ip_only == {
        "action": "deny",
        "port": "",
        "proto": "",
        "ip": "10.0.0.5",
        "src_ip": "",
        "src_port": "",
        "dst_ip": "10.0.0.5",
        "interface": "",
        "in_interface": "",
        "out_interface": "",
        "comment": "",
        "app": "",
        "direction": "out",
        "log_mode": "",
    }


@pytest.mark.anyio
async def test_per_rule_logging_and_event_filter():
    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="22",
            proto="tcp",
            ip="",
            comment="Logged SSH",
            app="",
            direction="in",
            log_mode="log-all",
            user={"username": "admin"},
        )
    mock_run.assert_awaited_once_with(
        "allow", "log-all", "22/tcp", "comment", "Logged SSH"
    )

    with pytest.raises(HTTPException) as exc:
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="22",
            proto="tcp",
            ip="",
            comment="",
            app="",
            direction="in",
            log_mode="invalid",
            user={"username": "admin"},
        )
    assert exc.value.status_code == 400

    status_out = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 22/tcp                     ALLOW IN    Anywhere                   (log-all) # Logged SSH\n"
    )
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=status_out)):
        rules_res = await ufw_router.get_rules(user={"username": "admin"})
    assert rules_res["rules"][0]["log_mode"] == "log-all"
    assert rules_res["rules"][0]["from"] == "Anywhere"
    assert rules_res["rules"][0]["comment"] == "Logged SSH"

    from backend.routers import logs_router

    log_lines = [
        "2026-12-01T22:00:00+02:00 h kernel: [UFW BLOCK] SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP DPT=80\n",
        "2026-12-01T22:00:01+02:00 h kernel: [UFW ALLOW] SRC=3.3.3.3 DST=2.2.2.2 PROTO=TCP DPT=22\n",
    ]
    with (
        patch("backend.routers.logs_router.os.path.exists", return_value=True),
        patch("backend.routers.logs_router._read_log_lines", return_value=log_lines),
    ):
        blocks_only = await logs_router.get_ufw_logs(event_filter="blocks", user={"username": "admin"})
        allow_only = await logs_router.get_ufw_logs(event_filter="allow", user={"username": "admin"})
        all_events = await logs_router.get_ufw_logs(event_filter="all", user={"username": "admin"})

    assert [x["event"] for x in blocks_only["logs"]] == ["BLOCK"]
    assert [x["event"] for x in allow_only["logs"]] == ["ALLOW"]
    assert [x["event"] for x in all_events["logs"]] == ["ALLOW", "BLOCK"]


@pytest.mark.anyio
async def test_set_default_policy_requires_superadmin_and_validates_inputs():
    with pytest.raises(HTTPException) as exc:
        await ufw_router.set_default_policy.__wrapped__(
            direction="incoming",
            policy="deny",
            user={"username": "op", "role": "operator"},
        )
    assert exc.value.status_code == 403

    with pytest.raises(HTTPException) as exc_dir:
        await ufw_router.set_default_policy.__wrapped__(
            direction="forward",
            policy="deny",
            user={"username": "admin", "role": "superadmin"},
        )
    assert exc_dir.value.status_code == 400

    with pytest.raises(HTTPException) as exc_pol:
        await ufw_router.set_default_policy.__wrapped__(
            direction="routed",
            policy="limit",
            user={"username": "admin", "role": "superadmin"},
        )
    assert exc_pol.value.status_code == 400

    mock_run = AsyncMock(return_value="Default routed policy changed to 'reject'")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action") as mock_log,
    ):
        res = await ufw_router.set_default_policy.__wrapped__(
            direction="ROUTED",
            policy="Reject",
            user={"username": "admin", "role": "superadmin"},
        )

    assert res["direction"] == "routed"
    assert res["policy"] == "reject"
    mock_run.assert_awaited_once_with("default", "reject", "routed")
    mock_log.assert_called_once_with("admin", "SET_DEFAULT", "routed=reject")


@pytest.mark.anyio
async def test_add_rule_supports_source_port_and_destination_ip():
    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            port="5432",
            proto="tcp",
            src_ip="192.168.1.0/24",
            src_port="1024:65535",
            dst_ip="10.0.0.5",
            direction="in",
            comment="Internal PG",
            user={"username": "admin"},
        )

    mock_run.assert_awaited_once_with(
        "allow",
        "from",
        "192.168.1.0/24",
        "port",
        "1024:65535",
        "to",
        "10.0.0.5",
        "port",
        "5432",
        "proto",
        "tcp",
        "comment",
        "Internal PG",
    )

    with pytest.raises(HTTPException) as exc:
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            src_port="1000:2000",
            proto="",
            user={"username": "admin"},
        )
    assert exc.value.status_code == 400

    with pytest.raises(HTTPException) as exc_dst:
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            dst_ip="999.999.1.1",
            user={"username": "admin"},
        )
    assert exc_dst.value.status_code == 400


@pytest.mark.anyio
async def test_interface_rules_discovery_validation_and_parsing():
    with patch(
        "backend.routers.ufw_router.os.listdir",
        return_value=["lo", "veth1234", "docker0", "wg0", "eth0", "br-abc"],
    ):
        ifaces_res = await ufw_router.get_interfaces(user={"username": "admin"})
    assert ifaces_res == {"interfaces": ["eth0", "wg0", "br-abc", "docker0"]}

    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            direction="in",
            interface="wg0",
            log_mode="log",
            user={"username": "admin"},
        )
    mock_run.assert_awaited_once_with("allow", "in", "on", "wg0", "log")

    mock_run.reset_mock()
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        await ufw_router.add_rule.__wrapped__(
            action="deny",
            direction="out",
            interface="eth0",
            port="25",
            proto="tcp",
            user={"username": "admin"},
        )
    mock_run.assert_awaited_once_with(
        "deny", "out", "on", "eth0", "from", "any", "to", "any", "port", "25", "proto", "tcp"
    )

    for bad_iface in ("lo", "eth0\n", "a" * 16, "bad iface"):
        with pytest.raises(HTTPException) as exc:
            await ufw_router.add_rule.__wrapped__(
                action="allow", interface=bad_iface, user={"username": "admin"}
            )
        assert exc.value.status_code == 400

    sample_numbered = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 80/tcp on eth0             ALLOW IN    Anywhere                   # Web\n"
        "[ 2] Anywhere on wg0            ALLOW IN    Anywhere (log)\n"
    )
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=sample_numbered)):
        parsed = await ufw_router.get_rules(user={"username": "admin"})
    assert parsed["rules"][0]["to"] == "80/tcp"
    assert parsed["rules"][0]["interface"] == "eth0"
    assert parsed["rules"][1]["to"] == "Anywhere"
    assert parsed["rules"][1]["interface"] == "wg0"
    assert parsed["rules"][1]["log_mode"] == "log"

    added_out = "Rules added:\nufw allow in on wg0 log\nufw deny out on eth0 to 10.0.0.5 port 25 proto tcp\n"
    parsed_added = ufw_router._parse_added_rules(added_out)
    assert parsed_added[0]["interface"] == "wg0"
    assert parsed_added[0]["log_mode"] == "log"
    assert parsed_added[1]["interface"] == "eth0"
    assert parsed_added[1]["action"] == "DENY OUT"


@pytest.mark.anyio
async def test_routed_rules_creation_validation_parsing_and_export():
    mock_run = AsyncMock(return_value="Rule added")
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            direction="route",
            in_interface="wg0",
            out_interface="eth0",
            src_ip="10.8.0.0/24",
            dst_ip="192.168.1.50",
            port="443",
            proto="tcp",
            log_mode="log",
            comment="WG to LAN HTTPS",
            user={"username": "admin"},
        )
    mock_run.assert_awaited_once_with(
        "route",
        "allow",
        "in",
        "on",
        "wg0",
        "out",
        "on",
        "eth0",
        "log",
        "from",
        "10.8.0.0/24",
        "to",
        "192.168.1.50",
        "port",
        "443",
        "proto",
        "tcp",
        "comment",
        "WG to LAN HTTPS",
    )

    with pytest.raises(HTTPException) as exc:
        await ufw_router.add_rule.__wrapped__(
            action="allow",
            direction="route",
            in_interface="lo",
            user={"username": "admin"},
        )
    assert exc.value.status_code == 400

    sample_numbered = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 192.168.1.50 443/tcp on eth0 ALLOW FWD   10.8.0.0/24 on wg0 (log)   # WG to LAN HTTPS\n"
    )
    with patch("backend.routers.ufw_router.run_ufw", new=AsyncMock(return_value=sample_numbered)):
        parsed = await ufw_router.get_rules(user={"username": "admin"})
    assert parsed["rules"][0]["action"] == "ALLOW FWD"
    assert parsed["rules"][0]["to"] == "192.168.1.50 443/tcp"
    assert parsed["rules"][0]["from"] == "10.8.0.0/24"
    assert parsed["rules"][0]["in_interface"] == "wg0"
    assert parsed["rules"][0]["out_interface"] == "eth0"
    assert parsed["rules"][0]["log_mode"] == "log"

    added_out = "ufw route allow in on wg0 out on eth0 log from 10.8.0.0/24 to 192.168.1.50 port 443 proto tcp comment 'WG'\n"
    parsed_added = ufw_router._parse_added_rules(added_out)
    assert parsed_added[0]["action"] == "ALLOW FWD"
    assert parsed_added[0]["in_interface"] == "wg0"
    assert parsed_added[0]["out_interface"] == "eth0"
    assert parsed_added[0]["log_mode"] == "log"

    exported = ufw_router._rule_to_export_dict(parsed["rules"][0])
    assert exported["direction"] == "route"
    assert exported["in_interface"] == "wg0"
    assert exported["out_interface"] == "eth0"


@pytest.mark.anyio
async def test_admin_denied_toggle_reset_logging_and_import():
    regular_admin = {"username": "op", "role": "admin"}
    for fn, kwargs in [
        (ufw_router.toggle_ufw.__wrapped__, {"action": "enable", "user": regular_admin}),
        (ufw_router.reset_firewall.__wrapped__, {"user": regular_admin}),
        (ufw_router.set_logging_level.__wrapped__, {"level": "low", "user": regular_admin}),
        (ufw_router.import_rules.__wrapped__, {"rules": [], "enable_after": False, "user": regular_admin}),
    ]:
        with pytest.raises(HTTPException) as exc:
            await fn(**kwargs)
        assert exc.value.status_code == 403


@pytest.mark.anyio
async def test_edit_rule_happy_path_and_insert_fallback():
    mock_run = AsyncMock(side_effect=["Deleted", "Rule inserted"])
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_run),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res = await ufw_router.edit_rule.__wrapped__(
            rule_id="2",
            action="allow",
            direction="route",
            in_interface="wg0",
            out_interface="eth0",
            src_ip="10.8.0.0/24",
            src_port="1024:65535",
            dst_ip="192.168.1.50",
            port="443",
            proto="tcp",
            log_mode="log",
            comment="Updated WG rule",
            user={"username": "admin"},
        )
    assert res == {"result": "Rule inserted"}
    assert mock_run.await_args_list[0].args == ("--force", "delete", "2")
    assert mock_run.await_args_list[1].args == (
        "insert",
        "2",
        "route",
        "allow",
        "in",
        "on",
        "wg0",
        "out",
        "on",
        "eth0",
        "log",
        "from",
        "10.8.0.0/24",
        "port",
        "1024:65535",
        "to",
        "192.168.1.50",
        "port",
        "443",
        "proto",
        "tcp",
        "comment",
        "Updated WG rule",
    )

    mock_fallback = AsyncMock(
        side_effect=["Deleted", HTTPException(status_code=400, detail="Invalid position"), "Rule added"]
    )
    with (
        patch("backend.routers.ufw_router.run_ufw", new=mock_fallback),
        patch("backend.routers.ufw_router.log_action"),
    ):
        res_fb = await ufw_router.edit_rule.__wrapped__(
            rule_id="5",
            action="allow",
            port="22",
            proto="tcp",
            user={"username": "admin"},
        )
    assert res_fb == {"result": "Rule added"}
    assert mock_fallback.await_args_list[2].args == ("allow", "22/tcp")
