import asyncio
import json
import os
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import ports_router
from backend.services import network_service
from backend.services.auth_service import get_current_user

_FAKE_ADDR_JSON = json.dumps(
    [
        {
            "ifname": "lo",
            "link_type": "loopback",
            "operstate": "UNKNOWN",
            "mtu": 65536,
            "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}],
        },
        {
            "ifname": "eth0",
            "link_type": "ether",
            "operstate": "UP",
            "mtu": 1500,
            "addr_info": [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24}],
        },
        {
            "ifname": "wlan0",
            "link_type": "ether",
            "operstate": "UP",
            "mtu": 1500,
            "addr_info": [{"family": "inet", "local": "10.0.0.50", "prefixlen": 24}],
        },
        {
            "ifname": "wg0",
            "link_type": "none",
            "operstate": "UNKNOWN",
            "mtu": 1420,
            "addr_info": [{"family": "inet", "local": "10.66.66.1", "prefixlen": 24}],
        },
        {
            "ifname": "docker0",
            "link_type": "ether",
            "operstate": "UP",
            "mtu": 1500,
            "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}],
        },
    ]
)

_FAKE_ROUTE_V4 = json.dumps([{"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"}])
_FAKE_ROUTE_V6 = json.dumps([])

_FAKE_DOCKER_NETS = [
    {
        "Id": "abcdef1234567890",
        "Name": "bridge",
        "Driver": "bridge",
        "Internal": False,
        "Options": {"com.docker.network.bridge.name": "docker0"},
        "IPAM": {"Config": [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}]},
        "Containers": {
            "111122223333": {"Name": "nginx-proxy", "IPv4Address": "172.17.0.2/16", "IPv6Address": ""},
        },
    }
]

_FAKE_DOCKER_CONTAINERS = [
    {
        "Id": "111122223333",
        "Names": ["/nginx-proxy"],
        "Ports": [{"IP": "0.0.0.0", "PublicPort": 443, "PrivatePort": 443, "Type": "tcp"}],
    }
]


def test_network_topology_classification_and_correlation():
    network_service._NETWORK_CACHE["ts"] = 0.0
    network_service._NETWORK_CACHE["data"] = None

    async def fake_run_cmd(args, timeout=5.0):
        if "addr" in args:
            return 0, _FAKE_ADDR_JSON, ""
        if "-6" in args:
            return 0, _FAKE_ROUTE_V6, ""
        return 0, _FAKE_ROUTE_V4, ""

    def fake_sock(path):
        if path == "/networks":
            return _FAKE_DOCKER_NETS
        if path == "/containers/json":
            return _FAKE_DOCKER_CONTAINERS
        return []

    with (
        patch.object(network_service, "_run_cmd", side_effect=fake_run_cmd),
        patch.object(network_service, "_query_docker_socket", side_effect=fake_sock),
        patch("backend.services.network_service.os.path.exists", return_value=True),
        patch.object(network_service, "_read_proc_flag", return_value=True),
    ):
        topo = asyncio.run(network_service.get_network_topology(force_refresh=True))

    by_name = {i["name"]: i for i in topo["interfaces"]}
    assert by_name["eth0"]["type"] == "WAN"
    assert by_name["eth0"]["gateway"] == "192.168.1.1"
    assert by_name["wlan0"]["type"] == "WiFi"
    assert by_name["wg0"]["type"] == "VPN"
    assert by_name["docker0"]["type"] == "Docker Bridge"
    assert by_name["lo"]["type"] == "Loopback"

    assert topo["summary"]["default_uplink"] == "eth0"
    assert topo["forwarding"]["ipv4"] is True
    assert topo["docker_networks"][0]["containers"][0]["published_ports"] == ["0.0.0.0:443->443/tcp"]
    assert any("Docker NAT" in c["scope"] for c in topo["correlations"])


def test_network_router_endpoints():
    app = FastAPI()
    app.include_router(ports_router.router)
    app.dependency_overrides[get_current_user] = lambda: {"username": "admin", "role": "admin"}

    fake_payload = {"summary": {"default_uplink": "eth0"}, "interfaces": [], "docker_networks": [], "correlations": []}
    with patch("backend.routers.ports_router.get_network_topology", AsyncMock(return_value=fake_payload)):
        client = TestClient(app)
        res = client.get("/api/network")
        assert res.status_code == 200
        assert res.json()["summary"]["default_uplink"] == "eth0"

        res_ref = client.post("/api/network/refresh")
        assert res_ref.status_code == 200
