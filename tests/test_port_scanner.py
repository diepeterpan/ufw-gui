from unittest.mock import AsyncMock, patch

import pytest

from backend.routers import ports_router
from backend.services import port_scanner_service as pss
from backend.services.recovery_guard import protect_firewall_mutation


def test_parse_ss_output_and_container_resolution(tmp_path):
    sample_ss = (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*      users:(("sshd",pid=101,fd=3))\n'
        'tcp   LISTEN 0      4096   [::]:443           [::]:*         users:(("nginx",pid=202,fd=6))\n'
        'udp   UNCONN 0      0      127.0.0.1:5353     0.0.0.0:*      users:(("avahi",pid=303,fd=7))\n'
        "tcp   LISTEN 0      128    *:8080             *:*\n"
    )
    cid = "a" * 64
    id_to_name = {cid: "web-proxy", cid[:12]: "web-proxy"}
    ip_to_name = {"172.17.0.5": "app-backend"}

    def fake_resolve(pid, ids, ips):
        if pid == 101:
            return "host"
        if pid == 202:
            return f"{ids[cid]} ({cid[:12]})"
        if pid == 303:
            return f"{ips['172.17.0.5']} (via docker-proxy)"
        return "host"

    with patch.object(pss, "_resolve_container_for_pid", side_effect=fake_resolve):
        rows = pss.parse_ss_output(sample_ss, id_to_name, ip_to_name)

    assert len(rows) == 4
    assert rows[0]["proto"] == "tcp"
    assert rows[0]["port"] == 22
    assert rows[0]["process"] == "sshd(101)"
    assert rows[0]["container"] == "host"
    assert rows[0]["is_loopback"] is False

    assert rows[1]["port"] == 443
    assert rows[1]["container"] == f"web-proxy ({cid[:12]})"

    assert rows[2]["proto"] == "udp"
    assert rows[2]["port"] == 5353
    assert rows[2]["is_loopback"] is True
    assert rows[2]["container"] == "app-backend (via docker-proxy)"

    assert rows[3]["port"] == 8080
    assert rows[3]["process"] == "-"
    assert rows[3]["container"] == "unknown (no PID)"


def test_match_rules_to_port_variants():
    rules = [
        {"id": "1", "to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": "SSH"},
        {"id": "2", "to": "80,443/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": "Web"},
        {"id": "3", "to": "8000:8010/tcp", "action": "DENY IN", "from": "Anywhere", "comment": "Blocked range"},
        {"id": "4", "to": "53", "action": "LIMIT IN", "from": "Anywhere", "comment": "DNS"},
    ]

    m22, s22 = pss.match_rules_to_port("tcp", 22, rules)
    assert s22 == "allow"
    assert [m["id"] for m in m22] == ["1"]

    m443, s443 = pss.match_rules_to_port("tcp", 443, rules)
    assert s443 == "allow"
    assert [m["id"] for m in m443] == ["2"]

    m8005, s8005 = pss.match_rules_to_port("tcp", 8005, rules)
    assert s8005 == "deny"
    assert [m["id"] for m in m8005] == ["3"]

    m53_udp, s53_udp = pss.match_rules_to_port("udp", 53, rules)
    assert s53_udp == "allow"
    assert [m["id"] for m in m53_udp] == ["4"]

    m9999, s9999 = pss.match_rules_to_port("tcp", 9999, rules)
    assert s9999 == "none"
    assert m9999 == []


@pytest.mark.anyio
async def test_port_scan_cache_refresh_and_invalidation():
    pss.invalidate_port_cache()
    scan_one = {"scanned_at": "2026-12-02T10:00:00+00:00", "warnings": [], "rows": [{"port": 22}]}
    scan_two = {"scanned_at": "2026-12-02T10:05:00+00:00", "warnings": [], "rows": [{"port": 80}]}
    scan_three = {"scanned_at": "2026-12-02T10:10:00+00:00", "warnings": [], "rows": [{"port": 443}]}

    mock_scan = AsyncMock(side_effect=[scan_one, scan_two, scan_three])
    with patch.object(pss, "run_port_scan", new=mock_scan):
        first = await pss.get_listening_ports(force_refresh=False)
        assert first["cached"] is False
        assert first["rows"] == [{"port": 22}]

        second = await pss.get_listening_ports(force_refresh=False)
        assert second["cached"] is True
        assert second["rows"] == [{"port": 22}]

        refreshed = await pss.get_listening_ports(force_refresh=True)
        assert refreshed["cached"] is False
        assert refreshed["rows"] == [{"port": 80}]

        pss.invalidate_port_cache()
        after_invalidate = await pss.get_listening_ports(force_refresh=False)
        assert after_invalidate["cached"] is False
        assert after_invalidate["rows"] == [{"port": 443}]

    assert mock_scan.await_count == 3
    pss.invalidate_port_cache()


@pytest.mark.anyio
async def test_protect_firewall_mutation_invalidates_port_cache():
    pss._port_scan_cache = {"scanned_at": "2026-12-02T10:00:00+00:00", "warnings": [], "rows": []}

    @protect_firewall_mutation
    async def dummy_mutation():
        return "ok"

    class _DummyGuard:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    with patch("backend.services.recovery_guard.firewall_mutation_guard", return_value=_DummyGuard()):
        res = await dummy_mutation()

    assert res == "ok"
    assert pss._port_scan_cache is None


@pytest.mark.anyio
async def test_ports_router_endpoints():
    sample_scan = {
        "scanned_at": "2026-12-02T10:00:00+00:00",
        "cached": True,
        "warnings": [],
        "rows": [
            {
                "proto": "tcp",
                "state": "LISTEN",
                "local_address": "0.0.0.0:22",
                "port": 22,
                "process": "sshd(101)",
                "pid": 101,
                "container": "host",
                "is_loopback": False,
            }
        ],
    }
    sample_rules = {
        "rules": [{"id": "1", "to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": "SSH"}]
    }
    with (
        patch("backend.routers.ports_router.get_listening_ports", new=AsyncMock(return_value=sample_scan)),
        patch("backend.routers.ports_router.get_rules", new=AsyncMock(return_value=sample_rules)),
    ):
        res = await ports_router.list_listening_ports(user={"username": "admin", "role": "admin"})
        assert res["cached"] is True
        assert res["rows"][0]["match_status"] == "allow"
        assert res["rows"][0]["matched_rules"][0]["id"] == "1"

        res_refresh = await ports_router.refresh_listening_ports(user={"username": "admin", "role": "admin"})
        assert res_refresh["rows"][0]["match_status"] == "allow"


def test_parse_ss_connections_with_tcp_info_counters():
    sample_ss = (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'tcp   ESTAB  0      0      10.0.0.5:443       203.0.113.10:55123 users:(("nginx",pid=200,fd=12))\n'
        "\t cubic wscale:7,7 rto:204 bytes_acked:4096 bytes_received:1024 segs_out:15 segs_in:9\n"
    )
    with patch.object(pss, "_resolve_container_for_pid", return_value="host"):
        rows = pss.parse_ss_connections_output(sample_ss, {}, {})

    assert len(rows) == 1
    assert rows[0]["bytes_in"] == 1024
    assert rows[0]["bytes_out"] == 4096
    assert rows[0]["packets_in"] == 9
    assert rows[0]["packets_out"] == 15
    assert rows[0]["counter_source"] == "ss"


def test_parse_conntrack_with_and_without_accounting():
    with_acct = (
        "ipv4 2 tcp 6 431999 ESTABLISHED "
        "src=198.51.100.20 dst=10.0.0.5 sport=51000 dport=8443 packets=12 bytes=2400 "
        "src=172.18.0.5 dst=198.51.100.20 sport=443 dport=51000 packets=18 bytes=9600 [ASSURED]\n"
    )
    docker_rows, host_counters, acct_enabled = pss._parse_conntrack_with_counters(
        with_acct, {"172.18.0.5": "web-proxy"}
    )
    assert acct_enabled is True
    assert len(docker_rows) == 1
    assert docker_rows[0]["packets_in"] == 12
    assert docker_rows[0]["bytes_in"] == 2400
    assert docker_rows[0]["packets_out"] == 18
    assert docker_rows[0]["bytes_out"] == 9600
    assert docker_rows[0]["counter_source"] == "conntrack"
    assert ("tcp", "10.0.0.5", 8443, "198.51.100.20", 51000) in host_counters

    without_acct = (
        "ipv4 2 tcp 6 431999 ESTABLISHED "
        "src=198.51.100.20 dst=10.0.0.5 sport=51000 dport=8443 "
        "src=172.18.0.5 dst=198.51.100.20 sport=443 dport=51000 [ASSURED]\n"
    )
    docker_rows_no, host_counters_no, acct_no = pss._parse_conntrack_with_counters(
        without_acct, {"172.18.0.5": "web-proxy"}
    )
    assert acct_no is False
    assert len(docker_rows_no) == 1
    assert "bytes_in" not in docker_rows_no[0]
    assert host_counters_no == {}
