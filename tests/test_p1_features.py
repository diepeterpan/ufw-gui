"""Tests for P1 features: per-rule hit counters, active connections, and IPv6 diagnostics/parsing."""

import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import ufw_router
from backend.services import port_scanner_service, rule_hits_service, system_diagnostics
from backend.utils.validators import is_valid_ip


class RuleHitCountersTests(unittest.TestCase):
    def test_parse_iptables_and_match_v4_and_v6_rules(self):
        v4_output = (
            "Chain ufw-user-input (1 references)\n"
            " pkts bytes target     prot opt in     out     source               destination\n"
            "  120  9600 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:22\n"
            "    5   300 DROP       all  --  *      *       10.0.0.5             0.0.0.0/0\n"
        )
        v6_output = (
            "Chain ufw-user-input (1 references)\n"
            " pkts bytes target     prot in     out     source               destination\n"
            "   42  3360 ACCEPT     tcp  *      *       fd00::/64            ::/0                 tcp dpt:22\n"
        )
        entries = rule_hits_service.parse_iptables_chain_verbose(v4_output, "in", is_v6=False)
        entries.extend(rule_hits_service.parse_iptables_chain_verbose(v6_output, "in", is_v6=True))

        rules = [
            {"id": "1", "to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere"},
            {"id": "2", "to": "Anywhere", "action": "DENY IN", "from": "10.0.0.5"},
            {"id": "3", "to": "22/tcp (v6)", "action": "ALLOW IN", "from": "fd00::/64"},
        ]
        hits = rule_hits_service.match_hits_to_rules(rules, entries)
        self.assertEqual(hits["1"], {"packets": 120, "bytes": 9600})
        self.assertEqual(hits["2"], {"packets": 5, "bytes": 300})
        self.assertEqual(hits["3"], {"packets": 42, "bytes": 3360})


class ActiveConnectionsTests(unittest.IsolatedAsyncioTestCase):
    def test_parse_ss_connections_filters_listen_and_parses_peers(self):
        ss_out = (
            "Netid State   Recv-Q Send-Q Local Address:Port   Peer Address:Port  Process\n"
            'tcp   LISTEN  0      128    0.0.0.0:22           0.0.0.0:*          users:(("sshd",pid=100,fd=3))\n'
            'tcp   ESTAB   0      0      192.168.1.10:22      192.168.1.50:54321 users:(("sshd",pid=101,fd=4))\n'
            'tcp   ESTAB   0      0      [fd00::1]:8080       [fd00::2]:44444    users:(("uvicorn",pid=202,fd=5))\n'
        )
        with patch.object(port_scanner_service, "_resolve_container_for_pid", return_value="host"):
            rows = port_scanner_service.parse_ss_connections_output(ss_out, {}, {})

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["state"], "ESTAB")
        self.assertEqual(rows[0]["local_port"], 22)
        self.assertEqual(rows[0]["peer_address"], "192.168.1.50:54321")
        self.assertEqual(rows[0]["peer_port"], 54321)
        self.assertEqual(rows[1]["local_port"], 8080)
        self.assertEqual(rows[1]["peer_port"], 44444)

    async def test_get_active_connections_uses_10s_cache(self):
        port_scanner_service._connections_cache = None
        port_scanner_service._connections_cache_ts = 0.0
        fake_scan = {"scanned_at": "2026-12-03T00:00:00Z", "warnings": [], "rows": []}
        with patch.object(port_scanner_service, "run_connections_scan", AsyncMock(return_value=fake_scan)) as mock_scan:
            first = await port_scanner_service.get_active_connections(force_refresh=False)
            second = await port_scanner_service.get_active_connections(force_refresh=False)
            third = await port_scanner_service.get_active_connections(force_refresh=True)

        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        self.assertFalse(third["cached"])
        self.assertEqual(mock_scan.call_count, 2)

    def test_enrich_connections_with_rules_inbound_and_outbound(self):
        scan = {
            "scanned_at": "2026-12-03T00:00:00Z",
            "warnings": [],
            "rows": [
                {
                    "proto": "tcp",
                    "state": "ESTAB",
                    "local_address": "192.168.1.10:22",
                    "local_port": 22,
                    "peer_address": "192.168.1.50:54321",
                    "peer_port": 54321,
                    "process": "sshd(101)",
                    "pid": 101,
                    "container": "host",
                    "is_loopback": False,
                },
                {
                    "proto": "tcp",
                    "state": "ESTAB",
                    "local_address": "192.168.1.10:49152",
                    "local_port": 49152,
                    "peer_address": "1.1.1.1:443",
                    "peer_port": 443,
                    "process": "curl(202)",
                    "pid": 202,
                    "container": "host",
                    "is_loopback": False,
                },
            ],
        }
        rules = [
            {"id": "1", "to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere"},
            {"id": "2", "to": "443/tcp", "action": "ALLOW OUT", "from": "Anywhere"},
        ]
        enriched = port_scanner_service.enrich_connections_with_rules(
            scan,
            rules,
            listening_ports=[{"proto": "tcp", "port": 22}],
        )
        self.assertEqual(enriched["rows"][0]["direction"], "in")
        self.assertEqual(enriched["rows"][0]["match_status"], "allow")
        self.assertEqual(enriched["rows"][0]["matched_rules"][0]["id"], "1")
        self.assertEqual(enriched["rows"][1]["direction"], "out")
        self.assertEqual(enriched["rows"][1]["match_status"], "allow")
        self.assertEqual(enriched["rows"][1]["matched_rules"][0]["id"], "2")

    def test_parse_nf_conntrack_identifies_docker_nat_flows(self):
        conntrack_out = (
            "ipv4     2 tcp      6 431999 ESTABLISHED "
            "src=203.0.113.5 dst=192.168.1.10 sport=54321 dport=443 "
            "src=172.18.0.5 dst=203.0.113.5 sport=443 dport=54321 [ASSURED]\n"
            "ipv4     2 tcp      6 431999 ESTABLISHED "
            "src=192.168.1.50 dst=192.168.1.10 sport=51111 dport=22 "
            "src=192.168.1.10 dst=192.168.1.50 sport=22 dport=51111 [ASSURED]\n"
        )
        docker_rows = port_scanner_service.parse_nf_conntrack(
            conntrack_out,
            {"172.18.0.5": "traefik"},
        )
        self.assertEqual(len(docker_rows), 1)
        self.assertEqual(docker_rows[0]["direction"], "in")
        self.assertEqual(docker_rows[0]["container"], "traefik")
        self.assertEqual(docker_rows[0]["client_address"], "203.0.113.5:54321")
        self.assertEqual(docker_rows[0]["host_address"], "192.168.1.10:443")
        self.assertEqual(docker_rows[0]["container_address"], "172.18.0.5:443")


class Ipv6DiagnosticsAndParsingTests(unittest.IsolatedAsyncioTestCase):
    def test_ipv6_diagnostics_warns_when_config_yes_but_kernel_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            default_ufw = os.path.join(tmp, "ufw")
            inet6 = os.path.join(tmp, "if_inet6")
            with open(default_ufw, "w", encoding="utf-8") as fh:
                fh.write("IPV6=yes\n")
            with (
                patch.object(system_diagnostics, "UFW_DEFAULT_FILE", default_ufw),
                patch.object(system_diagnostics, "PROC_IF_INET6", inet6),
                patch.object(system_diagnostics, "UFW_CONFIG_DIR", tmp),
                patch.object(system_diagnostics.shutil, "which", return_value="/usr/sbin/ufw"),
                patch.object(system_diagnostics, "_has_net_admin_capability", return_value=True),
            ):
                diag = system_diagnostics.collect_diagnostics()

        self.assertEqual(diag["ufw"]["ipv6_config"], "yes")
        self.assertFalse(diag["ufw"]["ipv6_kernel"])
        self.assertIn("ipv6_kernel_disabled", diag["hint_codes"])

    async def test_ipv6_rule_parsing_and_validation(self):
        self.assertTrue(is_valid_ip("fd00::/64"))
        self.assertTrue(is_valid_ip("2001:db8::1"))
        sample = (
            "Status: active\n\n"
            "     To                         Action      From\n"
            "     --                         ------      ----\n"
            "[ 1] 22/tcp (v6)                ALLOW IN    fd00::/64\n"
        )
        with patch.object(ufw_router, "run_ufw", AsyncMock(return_value=sample)):
            res = await ufw_router.get_rules(user={"username": "admin", "role": "superadmin"})
        self.assertEqual(len(res["rules"]), 1)
        self.assertEqual(res["rules"][0]["to"], "22/tcp (v6)")
        self.assertEqual(res["rules"][0]["from"], "fd00::/64")
