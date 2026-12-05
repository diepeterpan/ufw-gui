"""Curated IP/CIDR blocklist feeds & rules backed by kernel ipset + iptables."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from backend.services import filesystem_service
from backend.services.metrics_service import track_background_task
from backend.services.recovery_guard import (
    has_unresolved_recovery_marker,
    recovery_state_lock,
)

logger = logging.getLogger("ufw-gui.blocklists")

MAX_ENTRIES_PER_FEED = 100_000
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_CC_RE = re.compile(r"^[a-zA-Z]{2}$")

BLOCKLIST_PRESETS: dict[str, dict[str, str]] = {
    "spamhaus_drop": {
        "label": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "description": "Hijacked or leased netblocks used by spammers and botnets",
    },
    "spamhaus_edrop": {
        "label": "Spamhaus EDROP",
        "url": "https://www.spamhaus.org/drop/edrop.txt",
        "description": "Extended Spamhaus DROP netblocks",
    },
    "firehol_l1": {
        "label": "FireHOL Level 1",
        "url": "https://iplists.firehol.org/files/firehol_level1.netset",
        "description": "High-confidence attackers, bogons, and ransomware C2s",
    },
    "emerging_threats": {
        "label": "Emerging Threats Compromised",
        "url": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
        "description": "Known compromised hosts & active botnet IPs",
    },
    "tor_exits": {
        "label": "Tor Exit Nodes",
        "url": "https://check.torproject.org/torbulkexitlist",
        "description": "Public Tor exit node IP addresses",
    },
    "geoip_country": {
        "label": "Country GeoIP (IPdeny)",
        "url": "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone",
        "description": "Aggregated IPv4 netblocks for a 2-letter country code",
    },
}

_DIRECTION_CHAIN = {
    "in": ("ufw-gui-bl-in", "ufw-before-input", "src"),
    "out": ("ufw-gui-bl-out", "ufw-before-output", "dst"),
    "route": ("ufw-gui-bl-fwd", "ufw-before-forward", "src"),
}


def _blocklists_path() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "blocklists.json")


def load_blocklists_state() -> dict[str, Any]:
    path = _blocklists_path()
    if not os.path.exists(path):
        return {"feeds": [], "rules": []}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return {"feeds": [], "rules": []}
        feeds = data.get("feeds") if isinstance(data.get("feeds"), list) else []
        rules = data.get("rules") if isinstance(data.get("rules"), list) else []
        return {"feeds": feeds, "rules": rules}
    except (OSError, ValueError) as exc:
        logger.warning("Could not load blocklists state (%s).", type(exc).__name__)
        return {"feeds": [], "rules": []}


def save_blocklists_state(state: dict[str, Any]) -> None:
    path = _blocklists_path()
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".bl-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def validate_feed_name(name: str) -> str:
    clean = str(name or "").strip()
    if not _NAME_RE.fullmatch(clean):
        raise ValueError("Feed name must be 1–32 chars (letters, digits, '-' or '_').")
    return clean


def resolve_feed_url(preset: str, custom_url: str, country_code: str = "") -> str:
    clean_preset = str(preset or "custom").strip().lower()
    if clean_preset == "custom":
        url = str(custom_url or "").strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Custom feed URL must start with http:// or https://.")
        return url
    if clean_preset not in BLOCKLIST_PRESETS:
        raise ValueError(f"Unknown blocklist preset: {clean_preset}")
    tpl = BLOCKLIST_PRESETS[clean_preset]["url"]
    if "{cc}" in tpl:
        cc = str(country_code or "").strip().lower()
        if not _CC_RE.fullmatch(cc):
            raise ValueError("Country GeoIP requires a 2-letter country code (e.g. cn, ru).")
        return tpl.format(cc=cc)
    return tpl


def parse_blocklist_entries(
    raw_text: str,
    *,
    protect_lan: bool = True,
    max_entries: int = MAX_ENTRIES_PER_FEED,
) -> tuple[list[str], list[str], int]:
    """Parse plain-text IP/CIDR feed into deduplicated (v4, v6, skipped_private_count)."""
    v4_seen: set[str] = set()
    v6_seen: set[str] = set()
    v4_list: list[str] = []
    v6_list: list[str] = []
    skipped_private = 0

    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0].strip()
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if protect_lan and (
            net.is_private
            or net.is_loopback
            or net.is_link_local
            or net.is_multicast
            or net.is_reserved
            or net.is_unspecified
        ):
            skipped_private += 1
            continue
        cidr = str(net)
        if net.version == 4:
            if cidr not in v4_seen:
                v4_seen.add(cidr)
                v4_list.append(cidr)
        else:
            if cidr not in v6_seen:
                v6_seen.add(cidr)
                v6_list.append(cidr)
        if len(v4_list) + len(v6_list) >= max_entries:
            break

    return v4_list, v6_list, skipped_private


def ipset_names_for_feed(feed_id: str) -> tuple[str, str]:
    safe = re.sub(r"[^A-Za-z0-9_]", "", feed_id)[:18]
    return f"ufw_bl_{safe}_v4", f"ufw_bl_{safe}_v6"


async def _run_sys_cmd(args: list[str], stdin_text: str | None = None) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if stdin_text is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout_b, stderr_b = await proc.communicate(
        stdin_text.encode("utf-8") if stdin_text is not None else None
    )
    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


async def apply_ipset_entries(set_name: str, family: str, entries: list[str]) -> bool:
    """Atomically populate/swap an ipset table with the given CIDR entries."""
    ipset_bin = shutil.which("ipset")
    if not ipset_bin:
        return False
    tmp_name = f"{set_name[:24]}_tmp"
    await _run_sys_cmd(
        [ipset_bin, "create", set_name, "hash:net", "family", family, "maxelem", "131072", "-exist"]
    )
    await _run_sys_cmd([ipset_bin, "destroy", tmp_name])
    restore_lines = [f"create {tmp_name} hash:net family {family} maxelem 131072 -exist"]
    for cidr in entries:
        restore_lines.append(f"add {tmp_name} {cidr} -exist")
    rc, _out, err = await _run_sys_cmd([ipset_bin, "restore"], stdin_text="\n".join(restore_lines) + "\n")
    if rc != 0:
        logger.warning("ipset restore failed for %s: %s", set_name, err.strip())
        await _run_sys_cmd([ipset_bin, "destroy", tmp_name])
        return False
    await _run_sys_cmd([ipset_bin, "swap", tmp_name, set_name])
    await _run_sys_cmd([ipset_bin, "destroy", tmp_name])
    return True


def _sync_download_feed(url: str) -> str:
    resp = requests.get(url, timeout=20, headers={"User-Agent": "ufw-management/2.8"})
    resp.raise_for_status()
    return resp.text


async def sync_feed(feed_id: str) -> dict[str, Any]:
    """Download, validate, and atomically load a feed into kernel ipset."""
    state = load_blocklists_state()
    feed = next((f for f in state["feeds"] if f.get("id") == feed_id), None)
    if feed is None:
        raise ValueError("Blocklist feed not found.")

    url = str(feed.get("url") or "")
    raw_text = await asyncio.to_thread(_sync_download_feed, url)
    v4_list, v6_list, skipped = parse_blocklist_entries(
        raw_text, protect_lan=bool(feed.get("protect_lan", True))
    )
    set_v4, set_v6 = ipset_names_for_feed(feed_id)
    v4_ok = await apply_ipset_entries(set_v4, "inet", v4_list)
    v6_ok = await apply_ipset_entries(set_v6, "inet6", v6_list)

    feed["v4_count"] = len(v4_list)
    feed["v6_count"] = len(v6_list)
    feed["entry_count"] = len(v4_list) + len(v6_list)
    feed["skipped_private"] = skipped
    feed["last_synced_at"] = datetime.now(timezone.utc).isoformat()
    feed["last_error"] = "" if (v4_ok or v6_ok or not shutil.which("ipset")) else "ipset apply failed"
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    return feed


def _is_schedule_allowing_rule(rule: dict[str, Any], schedules: list[dict[str, Any]]) -> bool:
    sched_id = str(rule.get("schedule_id") or "").strip()
    if not sched_id:
        return True
    sched = next((s for s in schedules if s.get("id") == sched_id), None)
    if sched is None or not sched.get("enabled", True):
        return True
    from backend.services.schedules_service import evaluate_schedule_window

    w_state, _expired = evaluate_schedule_window(sched)
    return w_state == "active"


async def reconcile_blocklist_iptables() -> None:
    """Sync ufw-gui-bl-* chains in iptables/ip6tables for all active blocklist rules."""
    state = load_blocklists_state()
    feeds_by_id = {f.get("id"): f for f in state["feeds"]}
    from backend.services.schedules_service import load_schedules

    schedules = load_schedules()

    for binary, is_v6 in ((shutil.which("iptables"), False), (shutil.which("ip6tables"), True)):
        if not binary:
            continue
        for _dir, (chain, parent_chain, _match_dir) in _DIRECTION_CHAIN.items():
            await _run_sys_cmd([binary, "-N", chain])
            await _run_sys_cmd([binary, "-F", chain])
            rc_chk, _, _ = await _run_sys_cmd([binary, "-C", parent_chain, "-j", chain])
            if rc_chk != 0:
                await _run_sys_cmd([binary, "-I", parent_chain, "1", "-j", chain])

        for rule in state["rules"]:
            if not rule.get("enabled", True):
                continue
            feed = feeds_by_id.get(rule.get("feed_id"))
            if not feed or not feed.get("enabled", True):
                continue
            if not _is_schedule_allowing_rule(rule, schedules):
                continue

            direction = str(rule.get("direction") or "in").lower()
            chain, _parent, match_dir = _DIRECTION_CHAIN.get(direction, _DIRECTION_CHAIN["in"])
            set_v4, set_v6 = ipset_names_for_feed(str(feed.get("id") or ""))
            set_name = set_v6 if is_v6 else set_v4
            count = int(feed.get("v6_count", 0) if is_v6 else feed.get("v4_count", 0))
            if count <= 0:
                continue

            base_args = [binary, "-A", chain]
            iface = str(rule.get("interface") or "").strip()
            if iface:
                flag = "-o" if direction == "out" else "-i"
                base_args.extend([flag, iface])
            base_args.extend(
                [
                    "-m",
                    "set",
                    "--match-set",
                    set_name,
                    match_dir,
                    "-m",
                    "comment",
                    "--comment",
                    f"ufw_bl_rule:{rule['id']}",
                ]
            )
            if rule.get("log_mode"):
                await _run_sys_cmd(base_args + ["-j", "LOG", "--log-prefix", "[UFW BLOCK] "])
            action = "REJECT" if str(rule.get("action") or "drop").lower() == "reject" else "DROP"
            await _run_sys_cmd(base_args + ["-j", action])


async def get_blocklist_rule_hits() -> dict[str, dict[str, int]]:
    """Collect per-blocklist-rule packet/byte counters from ufw-gui-bl-* chains."""
    hits: dict[str, dict[str, int]] = {}
    for binary in (shutil.which("iptables"), shutil.which("ip6tables")):
        if not binary:
            continue
        for _dir, (chain, _parent, _md) in _DIRECTION_CHAIN.items():
            rc, out, _ = await _run_sys_cmd([binary, "-L", chain, "-v", "-n", "-x"])
            if rc != 0:
                continue
            for line in out.splitlines():
                m_rule = re.search(r"ufw_bl_rule:([A-Za-z0-9_-]+)", line)
                if not m_rule:
                    continue
                parts = line.split()
                if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
                    continue
                rid = m_rule.group(1)
                cur = hits.setdefault(rid, {"packets": 0, "bytes": 0})
                cur["packets"] += int(parts[0])
                cur["bytes"] += int(parts[1])
    return hits


async def start_blocklist_sync():
    """Every 15m, refresh any enabled blocklist feed whose auto-refresh interval is due."""
    while True:
        await asyncio.sleep(900)
        try:
            async with track_background_task("blocklist_sync"):
                async with recovery_state_lock():
                    if has_unresolved_recovery_marker():
                        continue
                    state = load_blocklists_state()
                    now = datetime.now(timezone.utc)
                    for feed in state["feeds"]:
                        hours = int(feed.get("refresh_hours") or 0)
                        if not feed.get("enabled", True) or hours <= 0:
                            continue
                        last_raw = str(feed.get("last_synced_at") or "").strip()
                        due = True
                        if last_raw:
                            try:
                                last_dt = datetime.fromisoformat(last_raw.replace("Z", "+00:00"))
                                due = (now - last_dt) >= timedelta(hours=hours)
                            except ValueError:
                                due = True
                        if due:
                            try:
                                await sync_feed(str(feed["id"]))
                            except Exception as exc:
                                logger.warning("Blocklist sync failed (%s).", type(exc).__name__)
        except Exception as exc:
            logger.warning("Blocklist sync loop failed (%s).", type(exc).__name__)
