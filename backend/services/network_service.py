"""Host network interfaces, routing, Docker networks, and UFW topology correlation."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import shutil
import time
from datetime import datetime, timezone
from typing import Any

from backend.services.port_scanner_service import _query_docker_socket

_NETWORK_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_CACHE_TTL_SECONDS = 10.0


async def _run_cmd(args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (
            proc.returncode or 0,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )
    except (OSError, asyncio.TimeoutError):
        return 1, "", ""


def _read_proc_flag(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip() == "1"
    except OSError:
        return False


def _is_wireless_iface(name: str) -> bool:
    if os.path.isdir(f"/sys/class/net/{name}/wireless"):
        return True
    return name.startswith(("wl", "wlan", "ath", "ra"))


def _classify_interface(
    name: str,
    link_type: str,
    v4_addrs: list[str],
    v6_addrs: list[str],
    is_default_gw: bool,
    docker_bridges: set[str],
) -> str:
    if name == "lo" or link_type == "loopback":
        return "Loopback"
    if name.startswith("veth"):
        return "Container veth"
    if name == "docker0" or name.startswith("br-") or name in docker_bridges:
        return "Docker Bridge"
    if name.startswith(("tun", "tap", "wg", "tailscale", "zt", "ppp")):
        return "VPN"
    if _is_wireless_iface(name):
        return "WiFi"
    if is_default_gw:
        return "WAN"
    # Check if any v4 address is public
    for cidr in v4_addrs:
        try:
            ip = ipaddress.ip_interface(cidr).ip
            if not (ip.is_private or ip.is_loopback or ip.is_link_local):
                return "WAN"
        except ValueError:
            pass
    if v4_addrs or v6_addrs:
        return "LAN"
    return "Other"


def _parse_ip_addr_json(raw: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except ValueError:
        return []


def _parse_routes_json(raw: str) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """Return (default_gw_by_dev, routes_by_dev)."""
    default_devs: dict[str, str] = {}
    routes: dict[str, dict[str, str]] = {}
    try:
        data = json.loads(raw)
        if not isinstance(data, list):
            return default_devs, routes
    except ValueError:
        return default_devs, routes

    for r in data:
        if not isinstance(r, dict):
            continue
        dev = str(r.get("dev") or "").strip()
        dst = str(r.get("dst") or "").strip()
        gw = str(r.get("gateway") or "").strip()
        if not dev:
            continue
        if dst == "default":
            default_devs[dev] = gw or "direct"
        routes.setdefault(dev, {})
        if gw:
            routes[dev]["gateway"] = gw
    return default_devs, routes


async def _collect_docker_topology() -> tuple[list[dict[str, Any]], list[str]]:
    """Collect Docker networks & connected containers without blocking the event loop."""
    networks: list[dict[str, Any]] = []
    warnings: list[str] = []

    raw_nets = None
    raw_containers = None

    if os.path.exists("/var/run/docker.sock"):
        raw_nets, raw_containers = await asyncio.gather(
            asyncio.to_thread(_query_docker_socket, "/networks"),
            asyncio.to_thread(_query_docker_socket, "/containers/json"),
        )
    elif shutil.which("docker"):
        rc_n, out_n, _ = await _run_cmd(["docker", "network", "ls", "-q"])
        if rc_n == 0 and out_n.strip():
            nids = [line.strip() for line in out_n.splitlines() if line.strip()]
            rc_ni, out_ni, _ = await _run_cmd(["docker", "network", "inspect", *nids])
            if rc_ni == 0:
                try:
                    raw_nets = json.loads(out_ni)
                except ValueError:
                    raw_nets = None
        rc_c, out_c, _ = await _run_cmd(["docker", "ps", "-q"])
        if rc_c == 0 and out_c.strip():
            cids = [line.strip() for line in out_c.splitlines() if line.strip()]
            rc_ci, out_ci, _ = await _run_cmd(["docker", "inspect", *cids])
            if rc_ci == 0:
                try:
                    raw_containers = json.loads(out_ci)
                except ValueError:
                    raw_containers = None
    else:
        return [], ["Docker socket/CLI not available; container network correlation skipped."]

    if not isinstance(raw_nets, list):
        return [], ["Could not query Docker networks."]

    # Map container name -> published ports from /containers/json or docker inspect
    ports_by_cname: dict[str, list[str]] = {}
    if isinstance(raw_containers, list):
        for c in raw_containers:
            if not isinstance(c, dict):
                continue
            names = c.get("Names") or ([c.get("Name")] if c.get("Name") else [])
            cname = str(names[0] if names else c.get("Id", "")[:12]).strip().lstrip("/")
            published: list[str] = []
            for p in c.get("Ports") or []:
                if isinstance(p, dict) and p.get("PublicPort"):
                    hip = p.get("IP") or "0.0.0.0"
                    published.append(f"{hip}:{p['PublicPort']}->{p.get('PrivatePort')}/{p.get('Type', 'tcp')}")
            # Inspect format fallback
            net_ports = (c.get("NetworkSettings") or {}).get("Ports") or {}
            if isinstance(net_ports, dict):
                for cport, bindings in net_ports.items():
                    if isinstance(bindings, list):
                        for b in bindings:
                            if isinstance(b, dict) and b.get("HostPort"):
                                hip = b.get("HostIp") or "0.0.0.0"
                                published.append(f"{hip}:{b['HostPort']}->{cport}")
            if cname:
                ports_by_cname[cname] = sorted(set(published))

    for net in raw_nets:
        if not isinstance(net, dict):
            continue
        nid = str(net.get("Id") or "")
        name = str(net.get("Name") or "")
        driver = str(net.get("Driver") or "bridge")
        internal = bool(net.get("Internal", False))
        opts = net.get("Options") or {}
        bridge_iface = str(opts.get("com.docker.network.bridge.name") or "").strip()
        if not bridge_iface and driver == "bridge" and nid:
            bridge_iface = "docker0" if name == "bridge" else f"br-{nid[:12]}"

        ipam_cfg = (net.get("IPAM") or {}).get("Config") or []
        subnets = [str(cfg.get("Subnet")) for cfg in ipam_cfg if isinstance(cfg, dict) and cfg.get("Subnet")]
        gateways = [str(cfg.get("Gateway")) for cfg in ipam_cfg if isinstance(cfg, dict) and cfg.get("Gateway")]

        containers_map = net.get("Containers") or {}
        containers: list[dict[str, Any]] = []
        if isinstance(containers_map, dict):
            for cid, cinfo in containers_map.items():
                if not isinstance(cinfo, dict):
                    continue
                cname = str(cinfo.get("Name") or cid[:12]).strip().lstrip("/")
                v4 = str(cinfo.get("IPv4Address") or "").split("/", 1)[0]
                v6 = str(cinfo.get("IPv6Address") or "").split("/", 1)[0]
                pub = ports_by_cname.get(cname, [])
                containers.append(
                    {
                        "id": str(cid)[:12],
                        "name": cname,
                        "ipv4": v4,
                        "ipv6": v6,
                        "published_ports": pub,
                        "exposure": "Internal Only" if (internal or not pub) else "Docker NAT (Bypasses UFW)",
                    }
                )
        containers.sort(key=lambda x: x["name"])

        networks.append(
            {
                "id": nid[:12],
                "name": name,
                "driver": driver,
                "internal": internal,
                "bridge_iface": bridge_iface,
                "subnets": subnets,
                "gateways": gateways,
                "containers": containers,
                "container_count": len(containers),
            }
        )

    networks.sort(key=lambda n: (n["driver"] != "bridge", n["name"]))
    return networks, warnings


async def get_network_topology(force_refresh: bool = False) -> dict[str, Any]:
    """Build host interfaces, Docker networks, and UFW traffic correlation."""
    now = time.monotonic()
    if not force_refresh and _NETWORK_CACHE["data"] is not None and (now - _NETWORK_CACHE["ts"]) < _CACHE_TTL_SECONDS:
        return _NETWORK_CACHE["data"]

    ip_bin = shutil.which("ip") or "/sbin/ip"
    (rc_a, out_a, _), (rc_r4, out_r4, _), (rc_r6, out_r6, _), (docker_nets, docker_warnings) = await asyncio.gather(
        _run_cmd([ip_bin, "-j", "addr", "show"]),
        _run_cmd([ip_bin, "-j", "route", "show"]),
        _run_cmd([ip_bin, "-6", "-j", "route", "show"]),
        _collect_docker_topology(),
    )

    raw_ifaces = _parse_ip_addr_json(out_a) if rc_a == 0 else []
    default_v4, routes_v4 = _parse_routes_json(out_r4) if rc_r4 == 0 else ({}, {})
    default_v6, _routes_v6 = _parse_routes_json(out_r6) if rc_r6 == 0 else ({}, {})

    docker_bridge_map = {n["bridge_iface"]: n["name"] for n in docker_nets if n.get("bridge_iface")}
    docker_bridges = set(docker_bridge_map.keys())

    interfaces: list[dict[str, Any]] = []
    for item in raw_ifaces:
        if not isinstance(item, dict):
            continue
        name = str(item.get("ifname") or "")
        if not name:
            continue
        link_type = str(item.get("link_type") or "")
        operstate = str(item.get("operstate") or "UNKNOWN").upper()
        mtu = int(item.get("mtu") or 0)
        mac = str(item.get("address") or "")

        v4_addrs: list[str] = []
        v6_addrs: list[str] = []
        for addr in item.get("addr_info") or []:
            if not isinstance(addr, dict):
                continue
            local = str(addr.get("local") or "")
            prefix = addr.get("prefixlen")
            fam = addr.get("family")
            if not local or prefix is None:
                continue
            cidr = f"{local}/{prefix}"
            if fam == "inet":
                v4_addrs.append(cidr)
            elif fam == "inet6":
                v6_addrs.append(cidr)

        is_default = name in default_devs_union(default_v4, default_v6)
        iface_type = _classify_interface(name, link_type, v4_addrs, v6_addrs, is_default, docker_bridges)
        gw = default_v4.get(name) or default_v6.get(name) or routes_v4.get(name, {}).get("gateway") or ""

        interfaces.append(
            {
                "name": name,
                "type": iface_type,
                "state": operstate,
                "mtu": mtu,
                "mac": mac,
                "ipv4": v4_addrs,
                "ipv6": v6_addrs,
                "gateway": gw,
                "is_default_uplink": is_default,
                "docker_network": docker_bridge_map.get(name, ""),
            }
        )

    # Sort priority: WAN -> LAN -> WiFi -> VPN -> Docker Bridge -> Loopback -> veth -> Other
    order = {"WAN": 0, "LAN": 1, "WiFi": 2, "VPN": 3, "Docker Bridge": 4, "Loopback": 5, "Container veth": 6, "Other": 7}
    interfaces.sort(key=lambda x: (order.get(x["type"], 9), x["name"]))

    ip_forward_v4 = _read_proc_flag("/proc/sys/net/ipv4/ip_forward")
    ip_forward_v6 = _read_proc_flag("/proc/sys/net/ipv6/conf/all/forwarding")

    wan_ifaces = [i for i in interfaces if i["type"] == "WAN"]
    lan_ifaces = [i for i in interfaces if i["type"] in {"LAN", "WiFi"}]
    vpn_ifaces = [i for i in interfaces if i["type"] == "VPN"]
    bridge_ifaces = [i for i in interfaces if i["type"] == "Docker Bridge"]

    # Traffic path correlations across the 3 zones
    correlations: list[dict[str, str]] = []
    for dn in docker_nets:
        published_count = sum(1 for c in dn["containers"] if c["published_ports"])
        if dn["internal"]:
            correlations.append(
                {
                    "path": f"Docker '{dn['name']}' -> Isolated",
                    "scope": "Internal Only",
                    "detail": f"{dn['container_count']} container(s) on {', '.join(dn['subnets']) or dn['driver']}; no external egress.",
                }
            )
        elif published_count > 0:
            uplink = wan_ifaces[0]["name"] if wan_ifaces else (lan_ifaces[0]["name"] if lan_ifaces else "host")
            correlations.append(
                {
                    "path": f"Docker '{dn['name']}' ({dn['bridge_iface'] or dn['driver']}) <-> {uplink}",
                    "scope": "Container <-> LAN/WAN (Docker NAT)",
                    "detail": f"{published_count} container(s) publish host ports via Docker PREROUTING/DOCKER-USER (bypasses ufw-user-input).",
                }
            )
        elif dn["container_count"] > 0:
            uplink = wan_ifaces[0]["name"] if wan_ifaces else "uplink"
            correlations.append(
                {
                    "path": f"Docker '{dn['name']}' ({dn['bridge_iface'] or dn['driver']}) -> {uplink}",
                    "scope": "Container -> Host NAT Outbound",
                    "detail": f"{dn['container_count']} container(s) reach LAN/WAN via MASQUERADE without published inbound ports.",
                }
            )

    for vpn in vpn_ifaces:
        target = lan_ifaces[0]["name"] if lan_ifaces else (wan_ifaces[0]["name"] if wan_ifaces else "host")
        correlations.append(
            {
                "path": f"VPN '{vpn['name']}' ({', '.join(vpn['ipv4']) or 'tunnel'}) <-> {target}",
                "scope": "VPN <-> Host/LAN",
                "detail": "Use 'in on " + vpn["name"] + "' or 'ufw route' rules to control VPN-to-LAN forwarding.",
            }
        )

    for lan in lan_ifaces:
        if wan_ifaces:
            correlations.append(
                {
                    "path": f"LAN '{lan['name']}' ({', '.join(lan['ipv4']) or 'subnet'}) <-> WAN '{wan_ifaces[0]['name']}'",
                    "scope": "LAN <-> Internet" if ip_forward_v4 else "Host <-> LAN",
                    "detail": (
                        "IPv4 forwarding is enabled; routed traffic is governed by UFW 'routed' (FORWARD) rules."
                        if ip_forward_v4
                        else "IPv4 forwarding is disabled; traffic terminates on the host (INPUT/OUTPUT)."
                    ),
                }
            )

    ufw_hints: list[str] = []
    if ip_forward_v4 or ip_forward_v6:
        ufw_hints.append("IP forwarding is enabled on this host — use Routed (ufw route) rules to filter forwarded traffic between interfaces.")
    if any(c["published_ports"] for dn in docker_nets for c in dn["containers"]):
        ufw_hints.append("Published Docker container ports bypass UFW's ufw-user-input chain via Docker NAT (use DOCKER-USER or bind 127.0.0.1).")
    if wan_ifaces:
        ufw_hints.append(f"Primary uplink interface is '{wan_ifaces[0]['name']}' — bind external-facing UFW rules with 'in on {wan_ifaces[0]['name']}'.")

    payload = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "forwarding": {"ipv4": ip_forward_v4, "ipv6": ip_forward_v6},
        "summary": {
            "interface_count": len(interfaces),
            "wan_count": len(wan_ifaces),
            "lan_count": len(lan_ifaces),
            "vpn_count": len(vpn_ifaces),
            "docker_bridge_count": len(bridge_ifaces),
            "docker_network_count": len(docker_nets),
            "docker_container_count": sum(n["container_count"] for n in docker_nets),
            "default_uplink": wan_ifaces[0]["name"] if wan_ifaces else "",
        },
        "interfaces": interfaces,
        "docker_networks": docker_nets,
        "correlations": correlations,
        "ufw_hints": ufw_hints,
        "warnings": docker_warnings,
    }
    _NETWORK_CACHE["ts"] = now
    _NETWORK_CACHE["data"] = payload
    return payload


def default_devs_union(d4: dict[str, str], d6: dict[str, str]) -> set[str]:
    return set(d4.keys()) | set(d6.keys())
