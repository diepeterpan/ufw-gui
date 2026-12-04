"""
UFW-WEB - Listening Ports & Container Scanner Service
Inspects listening sockets (`ss -tulpn`), maps PIDs to host or container
runtimes (Docker, Podman, nerdctl, crictl), caches the latest scan in memory,
and matches listening ports against active UFW rules.
"""

from __future__ import annotations

import asyncio
import glob
import http.client
import json
import logging
import os
import re
import shutil
import socket
import time
from datetime import datetime, timezone
from typing import Any

from backend.services.metrics_service import record_subprocess

logger = logging.getLogger(__name__)

_port_scan_cache: dict[str, Any] | None = None
_cache_lock = asyncio.Lock()


def invalidate_port_cache() -> None:
    """Clear the cached listening-port scan so the next request rescans."""
    global _port_scan_cache
    _port_scan_cache = None


def _add_container_mapping(mapping: dict[str, str], cid: str, cname: str) -> None:
    clean_id = cid.strip().lower()
    clean_name = cname.strip().lstrip("/")
    if not clean_id or not clean_name:
        return
    mapping.setdefault(clean_id, clean_name)
    mapping.setdefault(clean_id[:12], clean_name)


async def _run_cmd(args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        rc = proc.returncode or 0
        record_subprocess(args[0], (time.perf_counter() - t0) * 1000.0, failed=rc != 0)
        return (
            rc,
            stdout.decode("utf-8", errors="replace"),
            stderr.decode("utf-8", errors="replace"),
        )
    except (FileNotFoundError, OSError, asyncio.TimeoutError) as exc:
        record_subprocess(args[0], (time.perf_counter() - t0) * 1000.0, failed=True)
        return 1, "", str(exc)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _query_docker_socket(path: str) -> Any | None:
    """Query /var/run/docker.sock over Unix domain socket without needing docker CLI."""
    sock_path = "/var/run/docker.sock"
    if not os.path.exists(sock_path):
        return None
    conn: _UnixHTTPConnection | None = None
    try:
        conn = _UnixHTTPConnection(sock_path, timeout=5.0)
        conn.request("GET", path, headers={"Host": "localhost", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read()
        if not body:
            return {"_error": f"HTTP {resp.status} {resp.reason} (empty body)"}
        data = json.loads(body.decode("utf-8", errors="replace"))
        if resp.status >= 400 and isinstance(data, dict):
            return {"_error": data.get("message") or f"HTTP {resp.status} {resp.reason}"}
        return data
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return {"_error": f"{type(exc).__name__}: {exc}"}
    finally:
        if conn is not None:
            conn.close()


async def _collect_container_mappings() -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Collect container ID -> name and container IP -> name mappings."""
    id_to_name: dict[str, str] = {}
    ip_to_name: dict[str, str] = {}
    warnings: list[str] = []
    saw_runtime = False

    # 1. Docker CLI
    if shutil.which("docker"):
        saw_runtime = True
        rc, ps_out, _ = await _run_cmd(["docker", "ps", "-aq", "--no-trunc"])
        cids = [line.strip() for line in ps_out.splitlines() if line.strip()]
        if rc == 0 and cids:
            rc_ins, ins_out, _ = await _run_cmd(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{.Id}}\t{{.Name}}\t{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                    *cids,
                ]
            )
            if rc_ins == 0:
                for line in ins_out.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        _add_container_mapping(id_to_name, parts[0], parts[1])
                    if len(parts) >= 3 and parts[1].strip():
                        cname = parts[1].strip().lstrip("/")
                        for ip in parts[2].split():
                            ip_to_name.setdefault(ip.strip(), cname)

    # 1b. Docker Unix socket fallback (useful inside containers without docker CLI)
    if os.path.exists("/var/run/docker.sock"):
        saw_runtime = True
        sock_containers = _query_docker_socket("/containers/json?all=1")
        if isinstance(sock_containers, list):
            for item in sock_containers:
                if not isinstance(item, dict):
                    continue
                cid = str(item.get("Id") or "")
                names = item.get("Names") or []
                cname = str(names[0]) if names else ""
                _add_container_mapping(id_to_name, cid, cname)
                nets = (item.get("NetworkSettings") or {}).get("Networks") or {}
                if isinstance(nets, dict) and cname:
                    clean_name = cname.strip().lstrip("/")
                    for net_info in nets.values():
                        if isinstance(net_info, dict) and net_info.get("IPAddress"):
                            ip_to_name.setdefault(str(net_info["IPAddress"]), clean_name)
        elif isinstance(sock_containers, dict) and (
            sock_containers.get("_error") or sock_containers.get("message")
        ):
            err_msg = sock_containers.get("_error") or sock_containers.get("message")
            warnings.append(f"Docker socket error: {err_msg}")
        else:
            warnings.append("Could not read container list from /var/run/docker.sock.")

    # 2. On-disk Docker metadata fallback
    for cfg in glob.glob("/var/lib/docker/containers/[0-9a-f]*/config.v2.json"):
        try:
            cid = os.path.basename(os.path.dirname(cfg))
            with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            cname = str(data.get("Name") or "")
            _add_container_mapping(id_to_name, cid, cname)
        except OSError:
            continue
        except ValueError:
            continue

    # 3. Podman (root + rootless user runtimes)
    if shutil.which("podman"):
        rc, out, _ = await _run_cmd(
            ["podman", "ps", "-aq", "--no-trunc", "--format", "{{.Id}}\t{{.Names}}"]
        )
        if rc == 0:
            for line in out.splitlines():
                if "\t" in line:
                    cid, cname = line.split("\t", 1)
                    _add_container_mapping(id_to_name, cid, cname)
        for sock_path in glob.glob("/run/user/*/podman/podman.sock"):
            if not os.path.exists(sock_path):
                continue
            rc, out, _ = await _run_cmd(
                [
                    "podman",
                    "--url",
                    f"unix://{sock_path}",
                    "ps",
                    "-aq",
                    "--no-trunc",
                    "--format",
                    "{{.Id}}\t{{.Names}}",
                ]
            )
            if rc == 0:
                for line in out.splitlines():
                    if "\t" in line:
                        cid, cname = line.split("\t", 1)
                        _add_container_mapping(id_to_name, cid, cname)

    # 4. nerdctl (containerd)
    if shutil.which("nerdctl"):
        rc, out, _ = await _run_cmd(
            ["nerdctl", "ps", "-aq", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"]
        )
        if rc == 0:
            for line in out.splitlines():
                if "\t" in line:
                    cid, cname = line.split("\t", 1)
                    _add_container_mapping(id_to_name, cid, cname)

    # 5. crictl (CRI-O / containerd in Kubernetes/k3s)
    if shutil.which("crictl"):
        rc, out, _ = await _run_cmd(["crictl", "ps", "-a", "-o", "json"])
        if rc == 0 and out.strip():
            try:
                payload = json.loads(out)
                for item in payload.get("containers", []):
                    cid = str(item.get("id") or "")
                    cname = str((item.get("metadata") or {}).get("name") or "")
                    _add_container_mapping(id_to_name, cid, cname)
            except ValueError:
                pass

    if not saw_runtime and not id_to_name:
        warnings.append(
            "No container runtime socket or CLI found (mount /var/run/docker.sock:ro to resolve container names)."
        )

    return id_to_name, ip_to_name, warnings


def _resolve_container_for_pid(
    pid: int,
    id_to_name: dict[str, str],
    ip_to_name: dict[str, str],
) -> str:
    cgroup_path = f"/proc/{pid}/cgroup"
    try:
        with open(cgroup_path, "r", encoding="utf-8", errors="replace") as fh:
            cgroup_text = fh.read()
    except OSError:
        return "host / unknown"

    match = re.search(r"([0-9a-fA-F]{64})", cgroup_text)
    if match:
        cid = match.group(1).lower()
        name = id_to_name.get(cid) or id_to_name.get(cid[:12])
        if name:
            return f"{name} ({cid[:12]})"
        return f"container:{cid[:12]}"

    cmdline_path = f"/proc/{pid}/cmdline"
    try:
        with open(cmdline_path, "rb") as fh:
            cmdline = fh.read().replace(b"\x00", b" ").decode("utf-8", errors="replace")
    except OSError:
        cmdline = ""

    if "docker-proxy" in cmdline:
        ip_match = re.search(r"-container-ip\s+(\S+)", cmdline)
        if ip_match:
            proxy_ip = ip_match.group(1)
            matched = ip_to_name.get(proxy_ip)
            if matched:
                return f"{matched} (via docker-proxy)"

    return "host"


def _split_local_address(local_addr: str) -> tuple[str, int | None, bool]:
    """Split `ss` Local Address:Port into (address, port, is_loopback)."""
    if ":" not in local_addr:
        return local_addr, None, False
    addr_part, port_str = local_addr.rsplit(":", 1)
    clean_addr = addr_part.strip("[]")
    base_addr = clean_addr.split("%", 1)[0]
    is_loopback = base_addr == "::1" or base_addr.startswith("127.")
    port = int(port_str) if port_str.isdigit() else None
    return local_addr, port, is_loopback


def parse_ss_output(
    output: str,
    id_to_name: dict[str, str],
    ip_to_name: dict[str, str],
) -> list[dict[str, Any]]:
    """Parse `ss -tulpn` output into structured socket rows."""
    rows: list[dict[str, Any]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split(None, 6)
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        state = parts[1]
        local_addr = parts[4]
        extra = parts[6] if len(parts) > 6 else ""

        _, port, is_loopback = _split_local_address(local_addr)
        pid_match = re.search(r"pid=(\d+)", extra)
        proc_match = re.search(r'users:\(\("([^"]+)"', extra)
        pid = int(pid_match.group(1)) if pid_match else None
        proc = proc_match.group(1) if proc_match else "-"

        if pid is not None:
            proc_display = f"{proc}({pid})"
            container = _resolve_container_for_pid(pid, id_to_name, ip_to_name)
        else:
            proc_display = proc
            container = "unknown (no PID)"

        rows.append(
            {
                "proto": proto,
                "state": state,
                "local_address": local_addr,
                "port": port,
                "process": proc_display,
                "pid": pid,
                "container": container,
                "is_loopback": is_loopback,
            }
        )
    return rows


def _extract_rule_port_specs(rule_to: str) -> list[tuple[str, str]]:
    """Extract (port_spec, proto) pairs from a UFW rule `to` field."""
    cleaned = re.sub(r"\s*\(v6\)\s*$", "", str(rule_to or "").strip(), flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+on\s+\S+\s*$", "", cleaned, flags=re.IGNORECASE).strip()
    if not cleaned:
        return []

    specs: list[tuple[str, str]] = []
    for token in cleaned.split():
        if re.fullmatch(r"\d+(?:[:,-]\d+)*(?:/(?:tcp|udp|any))?", token, flags=re.IGNORECASE):
            if "/" in token:
                p_part, proto_part = token.split("/", 1)
                specs.append((p_part, proto_part.lower()))
            else:
                specs.append((token, "any"))
    return specs


def _port_matches_spec(port: int, spec: str) -> bool:
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            start_s, end_s = item.split(":", 1)
            if start_s.isdigit() and end_s.isdigit() and int(start_s) <= port <= int(end_s):
                return True
        elif "-" in item:
            start_s, end_s = item.split("-", 1)
            if start_s.isdigit() and end_s.isdigit() and int(start_s) <= port <= int(end_s):
                return True
        elif item.isdigit() and int(item) == port:
            return True
    return False


def _normalize_socket_proto(proto: str) -> str:
    low = proto.lower()
    if low.startswith("tcp"):
        return "tcp"
    if low.startswith("udp"):
        return "udp"
    return low


def match_rules_to_port(
    proto: str,
    port: int | None,
    rules: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """Return (matched_rules, match_status) for a listening socket."""
    if port is None:
        return [], "none"

    sock_proto = _normalize_socket_proto(proto)
    matches: list[dict[str, Any]] = []

    for rule in rules:
        specs = _extract_rule_port_specs(str(rule.get("to") or ""))
        if not specs:
            continue
        matched = False
        for port_spec, rule_proto in specs:
            if rule_proto not in ("any", "", sock_proto):
                continue
            if _port_matches_spec(port, port_spec):
                matched = True
                break
        if matched:
            matches.append(
                {
                    "id": rule.get("id"),
                    "action": rule.get("action", ""),
                    "to": rule.get("to", ""),
                    "from": rule.get("from", ""),
                    "interface": rule.get("interface", ""),
                    "in_interface": rule.get("in_interface", ""),
                    "out_interface": rule.get("out_interface", ""),
                    "log_mode": rule.get("log_mode", ""),
                    "comment": rule.get("comment", ""),
                }
            )

    if not matches:
        return [], "none"

    actions_upper = [str(m.get("action") or "").upper() for m in matches]
    if any("ALLOW" in a or "LIMIT" in a for a in actions_upper):
        return matches, "allow"
    return matches, "deny"


def enrich_ports_with_rules(
    scan_result: dict[str, Any],
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Attach current UFW rule matches to each scanned port row."""
    enriched_rows: list[dict[str, Any]] = []
    for row in scan_result.get("rows", []):
        matches, match_status = match_rules_to_port(
            str(row.get("proto") or ""),
            row.get("port"),
            rules,
        )
        enriched_rows.append(
            {
                **row,
                "matched_rules": matches,
                "match_status": match_status,
            }
        )
    return {
        "scanned_at": scan_result.get("scanned_at"),
        "cached": scan_result.get("cached", False),
        "warnings": list(scan_result.get("warnings", [])),
        "rows": enriched_rows,
        "docker_rows": list(scan_result.get("docker_rows", [])),
    }


def enrich_connections_with_rules(
    scan_result: dict[str, Any],
    rules: list[dict[str, Any]],
    listening_ports: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Attach inferred direction and UFW rule matches to active connections."""
    in_rules = [r for r in rules if "OUT" not in str(r.get("action") or "").upper()]
    out_rules = [r for r in rules if "OUT" in str(r.get("action") or "").upper()]
    listening_keys = {
        (_normalize_socket_proto(str(lp.get("proto") or "")), lp.get("port"))
        for lp in (listening_ports or [])
        if lp.get("port") is not None
    }

    enriched_rows: list[dict[str, Any]] = []
    for row in scan_result.get("rows", []):
        proto = str(row.get("proto") or "")
        norm_proto = _normalize_socket_proto(proto)
        local_port = row.get("local_port")
        if listening_ports is not None:
            direction = "in" if (norm_proto, local_port) in listening_keys else "out"
            if direction == "in":
                merged, match_status = match_rules_to_port(proto, local_port, in_rules)
            else:
                merged, match_status = match_rules_to_port(proto, row.get("peer_port"), out_rules)
        else:
            in_matches, _ = match_rules_to_port(proto, local_port, in_rules)
            out_matches, _ = match_rules_to_port(proto, row.get("peer_port"), out_rules)
            direction = "in" if in_matches and not out_matches else "out"
            seen: set[tuple[Any, str]] = set()
            merged = []
            for m in [*in_matches, *out_matches]:
                key = (m.get("id"), str(m.get("to") or ""))
                if key not in seen:
                    seen.add(key)
                    merged.append(m)
            if not merged:
                match_status = "none"
            else:
                actions_upper = [str(m.get("action") or "").upper() for m in merged]
                match_status = (
                    "allow"
                    if any("ALLOW" in a or "LIMIT" in a for a in actions_upper)
                    else "deny"
                )

        enriched_rows.append(
            {
                **row,
                "direction": direction,
                "matched_rules": merged,
                "match_status": match_status,
            }
        )
    return {
        "scanned_at": scan_result.get("scanned_at"),
        "cached": scan_result.get("cached", False),
        "warnings": list(scan_result.get("warnings", [])),
        "rows": enriched_rows,
        "docker_rows": list(scan_result.get("docker_rows", [])),
    }


async def run_port_scan() -> dict[str, Any]:
    """Execute the live socket + container scan and return un-enriched scan data."""
    warnings: list[str] = []
    if not shutil.which("ss"):
        warnings.append("`ss` command (iproute2) is not installed in this environment.")
        return {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "warnings": warnings,
            "rows": [],
        }

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        warnings.append("Backend is not running as root; PIDs and /proc cgroups may be hidden.")

    id_to_name, ip_to_name, runtime_warnings = await _collect_container_mappings()
    warnings.extend(runtime_warnings)
    rc, ss_out, ss_err = await _run_cmd(["ss", "-tulpn"])
    if rc != 0:
        warnings.append(ss_err.strip() or f"`ss -tulpn` exited with status {rc}.")
        rows: list[dict[str, Any]] = []
    else:
        rows = parse_ss_output(ss_out, id_to_name, ip_to_name)

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "warnings": warnings,
        "rows": rows,
    }


_CONNECTIONS_CACHE_TTL = 10.0
_CONNECTIONS_COUNTERS_CACHE_TTL = 5.0
_connections_cache: dict[str, Any] | None = None
_connections_cache_ts: float = 0.0
_connections_cache_with_counters: bool = False
_connections_lock = asyncio.Lock()


def _strip_ip_brackets_and_v4mapped(addr: str) -> tuple[str, int | None]:
    raw = str(addr or "").strip()
    if ":" not in raw:
        return raw, None
    if raw.startswith("["):
        ip_part, _, port_str = raw[1:].partition("]:")
    else:
        ip_part, _, port_str = raw.rpartition(":")
    if ip_part.startswith("::ffff:"):
        ip_part = ip_part[7:]
    port_num = int(port_str) if port_str.isdigit() else None
    return ip_part, port_num


def parse_ss_connections_output(
    output: str,
    id_to_name: dict[str, str],
    ip_to_name: dict[str, str],
) -> list[dict[str, Any]]:
    """Parse `ss -tupn` / `ss -tupni` non-listening sockets into structured active connection rows."""
    rows: list[dict[str, Any]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split(None, 6)
        proto_cand = parts[0].lower() if parts else ""
        if proto_cand not in {"tcp", "udp"}:
            # Continuation line from `ss -tupni` with kernel tcp_info metrics
            if rows and rows[-1].get("proto") == "tcp":
                last = rows[-1]
                rx_m = re.search(r"\bbytes_received:(\d+)", line)
                tx_m = re.search(r"\bbytes_acked:(\d+)", line)
                si_m = re.search(r"\bsegs_in:(\d+)", line)
                so_m = re.search(r"\bsegs_out:(\d+)", line)
                if rx_m or tx_m or si_m or so_m:
                    last["bytes_in"] = int(rx_m.group(1)) if rx_m else None
                    last["bytes_out"] = int(tx_m.group(1)) if tx_m else None
                    last["packets_in"] = int(si_m.group(1)) if si_m else None
                    last["packets_out"] = int(so_m.group(1)) if so_m else None
                    last["counter_source"] = "ss"
            continue
        if len(parts) < 6:
            continue
        proto = proto_cand
        state = parts[1]
        if state.upper() == "LISTEN":
            continue
        local_addr = parts[4]
        peer_addr = parts[5]
        extra = parts[6] if len(parts) > 6 else ""

        _, local_port, is_loopback = _split_local_address(local_addr)
        _, peer_port, _ = _split_local_address(peer_addr)
        pid_match = re.search(r"pid=(\d+)", extra)
        proc_match = re.search(r'users:\(\("([^"]+)"', extra)
        pid = int(pid_match.group(1)) if pid_match else None
        proc = proc_match.group(1) if proc_match else "-"

        if pid is not None:
            proc_display = f"{proc}({pid})"
            container = _resolve_container_for_pid(pid, id_to_name, ip_to_name)
        else:
            proc_display = proc
            container = "unknown (no PID)"

        rows.append(
            {
                "proto": proto,
                "state": state,
                "local_address": local_addr,
                "local_port": local_port,
                "peer_address": peer_addr,
                "peer_port": peer_port,
                "process": proc_display,
                "pid": pid,
                "container": container,
                "is_loopback": is_loopback,
            }
        )
    return rows


_NF_CONNTRACK_PATH = "/proc/net/nf_conntrack"


def _parse_conntrack_with_counters(
    output: str,
    ip_to_name: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[tuple[str, str, int, str, int], dict[str, Any]], bool]:
    """Parse /proc/net/nf_conntrack for Docker NAT rows and host flow counters."""
    docker_rows: list[dict[str, Any]] = []
    host_counters: dict[tuple[str, str, int, str, int], dict[str, Any]] = {}
    acct_enabled = False

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 6:
            continue
        proto = tokens[2].lower()
        if proto not in {"tcp", "udp"}:
            continue

        # TCP lines have a state token (e.g. ESTABLISHED) at index 5; UDP lines omit it
        state = tokens[5] if proto == "tcp" and not tokens[5].startswith("src=") else "-"

        kv_pairs: list[tuple[str, str]] = []
        for tok in tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                if k in {"src", "dst", "sport", "dport", "packets", "bytes"}:
                    kv_pairs.append((k, v))

        srcs = [v for k, v in kv_pairs if k == "src"]
        dsts = [v for k, v in kv_pairs if k == "dst"]
        sports = [v for k, v in kv_pairs if k == "sport"]
        dports = [v for k, v in kv_pairs if k == "dport"]
        pkts = [int(v) for k, v in kv_pairs if k == "packets" and v.isdigit()]
        bytess = [int(v) for k, v in kv_pairs if k == "bytes" and v.isdigit()]
        if len(srcs) < 2 or len(dsts) < 2 or len(sports) < 2 or len(dports) < 2:
            continue

        has_acct = len(pkts) >= 2 and len(bytess) >= 2
        if has_acct:
            acct_enabled = True

        orig_src, reply_src = srcs[0], srcs[1]
        orig_dst, reply_dst = dsts[0], dsts[1]
        orig_sport, reply_sport = sports[0], sports[1]
        orig_dport, reply_dport = dports[0], dports[1]

        if has_acct and orig_sport.isdigit() and orig_dport.isdigit():
            # Index both directions for host `ss` tuple lookup:
            # orig: orig_src:orig_sport -> orig_dst:orig_dport (packets[0], bytes[0])
            # reply: reply_src:reply_sport -> reply_dst:reply_dport (packets[1], bytes[1])
            host_counters[(proto, orig_dst, int(orig_dport), orig_src, int(orig_sport))] = {
                "packets_in": pkts[0],
                "bytes_in": bytess[0],
                "packets_out": pkts[1],
                "bytes_out": bytess[1],
                "counter_source": "conntrack",
            }
            host_counters[(proto, orig_src, int(orig_sport), orig_dst, int(orig_dport))] = {
                "packets_in": pkts[1],
                "bytes_in": bytess[1],
                "packets_out": pkts[0],
                "bytes_out": bytess[0],
                "counter_source": "conntrack",
            }

        if not ip_to_name:
            continue

        # Inbound DNAT: host receives on orig_dst:orig_dport, forwards to container reply_src:reply_sport
        in_container = ip_to_name.get(reply_src)
        out_container = ip_to_name.get(orig_src)
        if in_container and orig_dst != reply_src:
            row: dict[str, Any] = {
                "proto": proto,
                "direction": "in",
                "state": state,
                "client_address": f"{orig_src}:{orig_sport}",
                "host_address": f"{orig_dst}:{orig_dport}",
                "host_port": int(orig_dport) if orig_dport.isdigit() else None,
                "container_address": f"{reply_src}:{reply_sport}",
                "container_port": int(reply_sport) if reply_sport.isdigit() else None,
                "container": in_container,
            }
            if has_acct:
                row.update(
                    {
                        "packets_in": pkts[0],
                        "bytes_in": bytess[0],
                        "packets_out": pkts[1],
                        "bytes_out": bytess[1],
                        "counter_source": "conntrack",
                    }
                )
            docker_rows.append(row)
        elif out_container and orig_src != reply_dst:
            # Outbound SNAT/MASQUERADE: container orig_src:orig_sport -> remote orig_dst:orig_dport
            row = {
                "proto": proto,
                "direction": "out",
                "state": state,
                "client_address": f"{orig_dst}:{orig_dport}",
                "host_address": f"{reply_dst}:{reply_dport}",
                "host_port": int(reply_dport) if reply_dport.isdigit() else None,
                "container_address": f"{orig_src}:{orig_sport}",
                "container_port": int(orig_sport) if orig_sport.isdigit() else None,
                "container": out_container,
            }
            if has_acct:
                row.update(
                    {
                        "packets_in": pkts[1],
                        "bytes_in": bytess[1],
                        "packets_out": pkts[0],
                        "bytes_out": bytess[0],
                        "counter_source": "conntrack",
                    }
                )
            docker_rows.append(row)
    return docker_rows, host_counters, acct_enabled


def parse_nf_conntrack(
    output: str,
    ip_to_name: dict[str, str],
) -> list[dict[str, Any]]:
    """Parse /proc/net/nf_conntrack for DNAT'd connections into Docker container IPs."""
    docker_rows, _host_counters, _acct = _parse_conntrack_with_counters(output, ip_to_name)
    return docker_rows


def _read_nf_conntrack_text() -> str | None:
    try:
        with open(_NF_CONNTRACK_PATH, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


async def run_connections_scan(include_counters: bool = False) -> dict[str, Any]:
    """Execute a live `ss -tupn(i)` scan plus /proc/net/nf_conntrack Docker NAT correlation."""
    warnings: list[str] = []
    if not shutil.which("ss"):
        warnings.append("`ss` command (iproute2) is not installed in this environment.")
        return {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "warnings": warnings,
            "conntrack_acct_enabled": False,
            "rows": [],
            "docker_rows": [],
        }

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        warnings.append("Backend is not running as root; PIDs and /proc cgroups may be hidden.")

    id_to_name, ip_to_name, runtime_warnings = await _collect_container_mappings()
    warnings.extend(runtime_warnings)
    ss_args = ["ss", "-tupni"] if include_counters else ["ss", "-tupn"]
    rc, ss_out, ss_err = await _run_cmd(ss_args)
    if rc != 0:
        warnings.append(ss_err.strip() or f"`{' '.join(ss_args)}` exited with status {rc}.")
        rows: list[dict[str, Any]] = []
    else:
        rows = parse_ss_connections_output(ss_out, id_to_name, ip_to_name)

    conntrack_acct_enabled = False
    conntrack_text = await asyncio.to_thread(_read_nf_conntrack_text)
    if conntrack_text is None:
        docker_rows: list[dict[str, Any]] = []
        if ip_to_name:
            warnings.append(
                "Could not read /proc/net/nf_conntrack; Docker-Proxy / NAT connections unavailable."
            )
    else:
        docker_rows, host_counters, conntrack_acct_enabled = _parse_conntrack_with_counters(
            conntrack_text, ip_to_name
        )
        if include_counters and host_counters:
            for row in rows:
                local_ip, local_p = _strip_ip_brackets_and_v4mapped(row.get("local_address", ""))
                peer_ip, peer_p = _strip_ip_brackets_and_v4mapped(row.get("peer_address", ""))
                if local_p is not None and peer_p is not None:
                    matched = host_counters.get(
                        (row.get("proto", ""), local_ip, local_p, peer_ip, peer_p)
                    )
                    if matched:
                        row.update(matched)

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "warnings": warnings,
        "conntrack_acct_enabled": conntrack_acct_enabled,
        "rows": rows,
        "docker_rows": docker_rows,
    }


async def get_active_connections(
    force_refresh: bool = False,
    include_counters: bool = False,
) -> dict[str, Any]:
    """Return cached active connections scan (10s TTL, or 5s when counters are enabled)."""
    global _connections_cache, _connections_cache_ts, _connections_cache_with_counters
    ttl = _CONNECTIONS_COUNTERS_CACHE_TTL if include_counters else _CONNECTIONS_CACHE_TTL
    async with _connections_lock:
        now = time.monotonic()
        if (
            not force_refresh
            and _connections_cache is not None
            and (not include_counters or _connections_cache_with_counters)
            and (now - _connections_cache_ts) < ttl
        ):
            return {**_connections_cache, "cached": True}
        fresh = await run_connections_scan(include_counters=include_counters)
        _connections_cache = fresh
        _connections_cache_ts = time.monotonic()
        _connections_cache_with_counters = include_counters
        return {**fresh, "cached": False}


async def get_listening_ports(force_refresh: bool = False) -> dict[str, Any]:
    """Return cached listening-port scan or run a fresh scan when empty/forced."""
    global _port_scan_cache
    async with _cache_lock:
        if not force_refresh and _port_scan_cache is not None:
            return {**_port_scan_cache, "cached": True}
        fresh = await run_port_scan()
        _port_scan_cache = fresh
        return {**fresh, "cached": False}
