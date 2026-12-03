"""Read-only per-rule packet/byte hit counter collection via iptables/ip6tables."""

from __future__ import annotations

import asyncio
import re
import shutil
import time
from typing import Any

from backend.services.metrics_service import record_subprocess

_CHAINS = (
    ("ufw-user-input", "in"),
    ("ufw-user-output", "out"),
    ("ufw-user-forward", "fwd"),
)

_TARGET_MAP = {
    "ACCEPT": "ALLOW",
    "DROP": "DENY",
    "REJECT": "REJECT",
    "UFW-USER-LIMIT": "LIMIT",
    "UFW-USER-LIMIT-ACCEPT": "ALLOW",
}

_PORT_RE = re.compile(r"\bdpts?:(\d+(?::\d+)?)\b")
_SPORT_RE = re.compile(r"\bspts?:(\d+(?::\d+)?)\b")


async def _run_iptables(cmd: list[str], timeout: float = 3.0) -> tuple[int, str]:
    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        rc = proc.returncode or 0
        record_subprocess(cmd[0], (time.perf_counter() - t0) * 1000.0, failed=rc != 0)
        return rc, stdout_b.decode("utf-8", errors="replace")
    except (OSError, asyncio.TimeoutError):
        record_subprocess(cmd[0], (time.perf_counter() - t0) * 1000.0, failed=True)
        return 1, ""


def _normalize_target(raw_target: str) -> str:
    upper = raw_target.strip().upper()
    return _TARGET_MAP.get(upper, upper)


def parse_iptables_chain_verbose(
    output: str,
    direction: str,
    is_v6: bool = False,
) -> list[dict[str, Any]]:
    """Parse `iptables -L <chain> -v -n -x` output into structured counter entries."""
    entries: list[dict[str, Any]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Chain ") or line.startswith("pkts"):
            continue
        parts = line.split(None, 9)
        if len(parts) < 9:
            continue
        if not parts[0].isdigit() or not parts[1].isdigit():
            continue

        packets = int(parts[0])
        num_bytes = int(parts[1])
        target = _normalize_target(parts[2])
        if target in {"LOG", "RETURN", "UFW-BEFORE-LOGGING-INPUT"}:
            continue

        proto = parts[3].lower()
        # iptables -v has opt column (`--`), ip6tables -v omits `opt`
        if is_v6:
            in_if = parts[4]
            out_if = parts[5]
            src = parts[6]
            dst = parts[7]
            extra = " ".join(parts[8:]) if len(parts) > 8 else ""
        else:
            in_if = parts[5]
            out_if = parts[6]
            src = parts[7]
            dst = parts[8]
            extra = parts[9] if len(parts) > 9 else ""

        dpt_match = _PORT_RE.search(extra)
        spt_match = _SPORT_RE.search(extra)
        entries.append(
            {
                "packets": packets,
                "bytes": num_bytes,
                "action": target,
                "direction": direction,
                "is_v6": is_v6,
                "proto": "any" if proto == "all" else proto,
                "in_if": "" if in_if == "*" else in_if,
                "out_if": "" if out_if == "*" else out_if,
                "src": src,
                "dst": dst,
                "dport": dpt_match.group(1) if dpt_match else "",
                "sport": spt_match.group(1) if spt_match else "",
            }
        )
    return entries


def _rule_direction(action: str) -> str:
    upper = action.upper()
    if "OUT" in upper:
        return "out"
    if "FWD" in upper:
        return "fwd"
    return "in"


def _rule_action_base(action: str) -> str:
    return action.strip().upper().split()[0]


def _extract_ports_and_proto(to_field: str) -> tuple[set[str], str]:
    cleaned = re.sub(r"\s*\(v6\)\s*$", "", to_field.strip(), flags=re.IGNORECASE)
    if not cleaned or cleaned.lower() == "anywhere":
        return set(), ""
    tokens = cleaned.split()
    last = tokens[-1]
    if "/" in last:
        port_part, proto_part = last.split("/", 1)
        ports = {p.strip() for p in port_part.split(",") if p.strip()}
        return ports, proto_part.lower().strip()
    if re.fullmatch(r"[0-9,:]+", last):
        ports = {p.strip() for p in last.split(",") if p.strip()}
        return ports, ""
    return set(), ""


def _ip_matches(rule_ip: str, ipt_ip: str, is_v6: bool) -> bool:
    cleaned = re.sub(r"\s*\(v6\)\s*$", "", rule_ip.strip(), flags=re.IGNORECASE)
    if not cleaned or cleaned.lower() == "anywhere":
        return ipt_ip in {"0.0.0.0/0", "::/0"}
    first = cleaned.split()[0]
    if "/" in first:
        return first == ipt_ip
    if is_v6:
        return ipt_ip == first or ipt_ip == f"{first}/128"
    return ipt_ip == first or ipt_ip == f"{first}/32"


def match_hits_to_rules(
    rules: list[dict[str, Any]],
    chain_entries: list[dict[str, Any]],
) -> dict[str, dict[str, int]]:
    """Aggregate iptables/ip6tables packet & byte counters per UFW rule ID."""
    hits: dict[str, dict[str, int]] = {}
    for rule in rules:
        rule_id = str(rule.get("id", ""))
        if not rule_id:
            continue
        to_str = str(rule.get("to", ""))
        from_str = str(rule.get("from", ""))
        action_str = str(rule.get("action", ""))
        is_v6 = "(v6)" in to_str.lower() or "(v6)" in from_str.lower()
        direction = _rule_direction(action_str)
        action_base = _rule_action_base(action_str)
        ports, proto = _extract_ports_and_proto(to_str)
        in_iface = str(rule.get("in_interface") or "")
        out_iface = str(rule.get("out_interface") or "")

        total_pkts = 0
        total_bytes = 0
        for entry in chain_entries:
            if entry["is_v6"] != is_v6:
                continue
            if entry["direction"] != direction:
                continue
            if entry["action"] != action_base:
                continue
            if proto and entry["proto"] not in {proto, "any"}:
                continue
            if ports and entry["dport"] not in ports:
                continue
            if in_iface and entry["in_if"] != in_iface:
                continue
            if out_iface and entry["out_if"] != out_iface:
                continue
            if not _ip_matches(from_str, entry["src"], is_v6):
                continue
            total_pkts += entry["packets"]
            total_bytes += entry["bytes"]

        hits[rule_id] = {"packets": total_pkts, "bytes": total_bytes}
    return hits


async def get_rule_hit_counters(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Collect live hit counters from iptables/ip6tables for the given UFW rules."""
    entries: list[dict[str, Any]] = []
    any_ok = False

    ipt = shutil.which("iptables")
    if ipt:
        for chain, direction in _CHAINS:
            rc, out = await _run_iptables([ipt, "-L", chain, "-v", "-n", "-x"])
            if rc == 0:
                any_ok = True
                entries.extend(parse_iptables_chain_verbose(out, direction, is_v6=False))

    ip6t = shutil.which("ip6tables")
    if ip6t:
        for chain, direction in _CHAINS:
            rc, out = await _run_iptables([ip6t, "-L", chain, "-v", "-n", "-x"])
            if rc == 0:
                any_ok = True
                entries.extend(parse_iptables_chain_verbose(out, direction, is_v6=True))

    return {
        "available": any_ok,
        "hits": match_hits_to_rules(rules, entries) if any_ok else {},
    }
