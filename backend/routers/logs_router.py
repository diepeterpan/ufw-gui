"""
UFW-WEB - Logs and statistics router
"""

import asyncio
import logging
import os
import re
import sqlite3
import time

from fastapi import APIRouter, Depends

from backend.services.auth_service import get_current_user
from backend.services.database_service import get_stats_last_24h
from backend.services.metrics_service import record_subprocess

current_user_dependency = Depends(get_current_user)
logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["Logs"])


def _read_log_lines(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as log_file:
        return log_file.readlines()


PROTO_MAP = {
    "1": "ICMP",
    "2": "IGMP",
    "6": "TCP",
    "17": "UDP",
    "41": "IPv6",
    "47": "GRE",
    "50": "ESP",
    "58": "ICMPv6",
}


def _parse_ufw_log_lines(lines: list[str], event_filter: str = "blocks") -> list[dict]:
    if event_filter == "allow":
        allowed_events = ("ALLOW", "AUDIT")
    elif event_filter == "all":
        allowed_events = ("BLOCK", "REJECT", "ALLOW", "AUDIT")
    else:
        allowed_events = ("BLOCK", "REJECT")

    parsed = []
    for line in lines[-500:]:
        ev_match = re.search(r"\[UFW (BLOCK|REJECT|ALLOW|AUDIT)\]", line)
        if ev_match and ev_match.group(1) in allowed_events:
            src = re.search(r"SRC=([\d\.:a-fA-F]+)", line)
            dst = re.search(r"DST=([\d\.:a-fA-F]+)", line)
            proto = re.search(r"PROTO=(\w+)", line)
            dpt = re.search(r"DPT=(\d+)", line)
            if src:
                time_val = line[:15]
                if line.startswith("["):
                    end_bracket = line.find("]")
                    if end_bracket != -1:
                        time_val = line[1:end_bracket].strip()
                else:
                    parts = line.split()
                    if parts and "T" in parts[0] and len(parts[0]) >= 19:
                        time_val = parts[0]
                    elif len(parts) >= 3:
                        time_val = " ".join(parts[:3])
                raw_proto = proto.group(1) if proto else "?"
                proto_name = PROTO_MAP.get(raw_proto, raw_proto)
                parsed.append(
                    {
                        "time": time_val,
                        "event": ev_match.group(1),
                        "src": src.group(1),
                        "dst": dst.group(1) if dst else "-",
                        "proto": proto_name,
                        "port": dpt.group(1) if dpt else "-",
                    }
                )
    return parsed[::-1][:40]


async def _read_dmesg_lines() -> list[str] | None:
    """Try reading kernel UFW logs from dmesg; return None if unavailable."""
    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            "dmesg",
            "-T",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await proc.communicate()
        record_subprocess("dmesg", (time.perf_counter() - t0) * 1000.0, failed=proc.returncode != 0)
        if proc.returncode == 0:
            return stdout.decode("utf-8", errors="replace").splitlines()
    except OSError:
        record_subprocess("dmesg", (time.perf_counter() - t0) * 1000.0, failed=True)
    return None


@router.get("/logs")
async def get_ufw_logs(event_filter: str = "blocks", user=current_user_dependency):
    if event_filter not in ("blocks", "allow", "all"):
        event_filter = "blocks"
    log_path = (
        "/var/log/ufw.log" if os.path.exists("/var/log/ufw.log") else "/var/log/syslog"
    )
    if os.path.exists(log_path):
        try:
            lines = await asyncio.to_thread(_read_log_lines, log_path)
            return {"logs": _parse_ufw_log_lines(lines, event_filter), "source": "rsyslog"}
        except OSError as exc:
            logger.warning("Could not read UFW logs (%s).", type(exc).__name__)

    dmesg_lines = await _read_dmesg_lines()
    if dmesg_lines is not None:
        return {"logs": _parse_ufw_log_lines(dmesg_lines, event_filter), "source": "dmesg"}

    return {"logs": [], "source": "none"}


@router.get("/stats")
async def get_stats(user=current_user_dependency):
    try:
        hourly = get_stats_last_24h()
        return {"hourly": hourly}
    except sqlite3.Error as exc:
        logger.warning("Could not load firewall statistics (%s).", type(exc).__name__)
        return {"hourly": [], "error": "Statistics are unavailable."}
