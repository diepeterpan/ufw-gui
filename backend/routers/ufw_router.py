"""
UFW-WEB - UFW firewall router
"""

import hashlib
import json
import logging
import os
import re
import shlex
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from backend.services.aliases_service import attach_alias_tags, get_alias
from backend.services.auth_service import get_current_user
from backend.services.database_service import log_action
from backend.services.disabled_rules_service import (
    add_disabled_rule,
    get_disabled_rule,
    load_disabled_rules,
    remove_disabled_rule,
    save_disabled_rules,
)
from backend.services.inactive_rules_service import (
    get_inactive_rule,
    load_inactive_rules,
    remove_inactive_rule,
    save_inactive_rules,
    update_inactive_rule,
)
from backend.services.recovery_guard import protect_firewall_mutation
from backend.services.rule_hits_service import get_rule_hit_counters
from backend.services.schedules_service import (
    _norm_rule,
    load_schedules,
    reconcile_schedules_once,
    save_schedules,
    validate_schedule_fields,
)
from backend.services.subprocess_service import run_ufw
from backend.services.system_diagnostics import collect_diagnostics
from backend.utils.validators import (
    is_valid_comment,
    is_valid_interface,
    is_valid_ip,
    is_valid_port,
    is_valid_proto,
    validate_args,
)

current_user_dependency = Depends(get_current_user)
logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["UFW"])


@router.get("/diagnostics")
async def get_diagnostics(user=current_user_dependency):
    """Read-only checks that explain an empty or unavailable UFW panel."""
    return collect_diagnostics()


@router.get("/status")
async def get_status(user=current_user_dependency):
    try:
        output = await run_ufw("status")
    except HTTPException as exc:
        # Storage/recovery failures must remain visible as HTTP 503. A failed
        # UFW command is a diagnostic state, not proof that UFW is inactive.
        if exc.status_code == 503:
            raise
        logger.warning("UFW status command failed with HTTP %s.", exc.status_code)
        return {"status": "unknown", "error_code": "ufw_command_failed"}
    except OSError as exc:
        logger.warning("Could not read UFW status (%s).", type(exc).__name__)
        return {"status": "unknown", "error_code": "ufw_command_unavailable"}

    status_lines = {
        line.strip().lower()
        for line in output.splitlines()
        if line.strip().lower() in {"status: active", "status: inactive"}
    }
    if status_lines == {"status: active"}:
        return {"status": "running"}
    if status_lines == {"status: inactive"}:
        return {"status": "inactive"}

    logger.warning("UFW status output did not contain a recognized status line.")
    return {"status": "unknown", "error_code": "ufw_status_unrecognized"}


@router.post("/toggle")
@protect_firewall_mutation
async def toggle_ufw(
    action: str = Body(..., embed=True),
    user=current_user_dependency,
):
    if user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="Superadmin access required")
    if action not in ["enable", "disable", "reload"]:
        raise HTTPException(status_code=400, detail="Invalid action")
    res = await run_ufw("--force", action)
    log_action(user["username"], "TOGGLE_UFW", action)
    return {"result": res}


def _parse_added_rules(output: str) -> list[dict]:
    """Parse `ufw show added` output into rule objects when UFW is inactive."""
    rules = []
    idx = 0
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith("ufw "):
            continue
        idx += 1
        comment = ""
        comment_match = re.search(r"\s+comment\s+'([^']*)'$", line)
        if comment_match:
            comment = comment_match.group(1)
            body = line[: comment_match.start()].strip()
        else:
            body = line

        try:
            parts = shlex.split(body)
        except ValueError:
            parts = body.split()

        # parts[0] is "ufw", optionally followed by "route", then action (allow/deny/reject/limit)
        pos = 1
        is_route = False
        if pos < len(parts) and parts[pos].lower() == "route":
            is_route = True
            pos += 1
        base_action = parts[pos].upper() if pos < len(parts) else "ALLOW"
        pos += 1
        direction = "FWD" if is_route else "IN"
        in_interface = ""
        out_interface = ""
        while pos < len(parts):
            tok_low = parts[pos].lower()
            if tok_low in ("in", "out"):
                if not is_route:
                    direction = tok_low.upper()
                if pos + 2 < len(parts) and parts[pos + 1].lower() == "on":
                    if tok_low == "in":
                        in_interface = parts[pos + 2]
                    else:
                        out_interface = parts[pos + 2]
                    pos += 3
                    continue
                pos += 1
                continue
            break
        interface = in_interface or out_interface
        log_mode = ""
        if pos < len(parts) and parts[pos].lower() in ("log", "log-all"):
            log_mode = parts[pos].lower()
            pos += 1
        action = f"{base_action} {direction}"

        from_val = "Anywhere"
        dst_ip = ""
        port_val = ""
        proto_val = ""
        app_val = ""
        target_val = ""

        rest = parts[pos:]
        i = 0
        while i < len(rest):
            tok = rest[i]
            low = tok.lower()
            if low == "from" and i + 1 < len(rest):
                val = rest[i + 1]
                from_val = "Anywhere" if val.lower() == "any" else val
                i += 2
            elif low == "to" and i + 1 < len(rest):
                val = rest[i + 1]
                dst_ip = "" if val.lower() == "any" else val
                i += 2
            elif low == "port" and i + 1 < len(rest):
                port_val = rest[i + 1]
                i += 2
            elif low == "proto" and i + 1 < len(rest):
                proto_val = rest[i + 1]
                i += 2
            elif low == "app" and i + 1 < len(rest):
                app_val = rest[i + 1]
                i += 2
            else:
                if not target_val:
                    target_val = tok
                i += 1

        port_part = ""
        if app_val:
            port_part = app_val
        elif port_val:
            port_part = f"{port_val}/{proto_val}" if proto_val else port_val
        elif target_val:
            port_part = target_val

        if dst_ip and port_part:
            to_val = f"{dst_ip} {port_part}"
        elif dst_ip:
            to_val = dst_ip
        elif port_part:
            to_val = port_part
        else:
            to_val = "Anywhere"

        rules.append(
            {
                "id": str(idx),
                "to": to_val,
                "action": action,
                "from": from_val,
                "interface": interface,
                "in_interface": in_interface,
                "out_interface": out_interface,
                "log_mode": log_mode,
                "comment": comment,
                "raw": raw_line,
            }
        )
    return rules


def _interface_sort_key(name: str) -> tuple[int, str]:
    low = name.lower()
    if low == "docker0" or low.startswith(("br-", "virbr", "vmbr")):
        return (1, low)
    return (0, low)


@router.get("/interfaces")
async def get_interfaces(user=current_user_dependency):
    """List host network interfaces from /sys/class/net (excluding lo and ephemeral veth*)."""
    net_dir = "/sys/class/net"
    try:
        entries = os.listdir(net_dir)
    except OSError:
        return {"interfaces": []}

    interfaces = [
        name
        for name in entries
        if name != "lo"
        and not name.startswith("veth")
        and is_valid_interface(name)
    ]
    interfaces.sort(key=_interface_sort_key)
    return {"interfaces": interfaces}


@router.get("/apps")
async def get_apps(user=current_user_dependency):
    """List available UFW application profiles."""
    try:
        output = await run_ufw("app", "list")
    except (HTTPException, OSError):
        return {"apps": []}

    apps = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("available applications"):
            continue
        apps.append(stripped)
    return {"apps": apps}


def _strip_iface_clause(raw_col: str) -> tuple[str, str]:
    col = raw_col.strip()
    m = re.search(
        r"\bon\s+([a-zA-Z0-9_.:-]+)(?=\s*(?:\(v6\))?$)",
        col,
        flags=re.IGNORECASE,
    )
    if not m:
        return col, ""
    iface = m.group(1)
    cleaned = (col[: m.start()] + col[m.end() :]).strip()
    if not cleaned or cleaned.lower() == "(v6)":
        cleaned = f"Anywhere {cleaned}".strip()
    return cleaned, iface


def _compute_rules_hash(rules: list[dict]) -> str:
    canonical = json.dumps(rules, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _verify_expected_rules_hash(if_match: str | None, user) -> None:
    if not isinstance(if_match, str):
        return
    expected = if_match.strip().strip('"')
    if not expected:
        return
    current = await get_rules(user=user)
    if current.get("rules_hash") != expected:
        raise HTTPException(
            status_code=409,
            detail=(
                "rules_conflict: Firewall rules changed on the server since you "
                "loaded this view. Refresh and try again."
            ),
        )


@router.get("/rules")
async def get_rules(user=current_user_dependency):
    try:
        output = await run_ufw("status", "numbered")
        if output.strip().lower() == "status: inactive":
            added_output = await run_ufw("show", "added")
            inactive_rules = _parse_added_rules(added_output)
            return {
                "rules": inactive_rules,
                "rules_hash": _compute_rules_hash(inactive_rules),
            }

        rules = []
        pattern = r"\[\s*(\d+)\]\s+(.*?)\s+(ALLOW IN|DENY IN|REJECT IN|LIMIT IN|ALLOW OUT|DENY OUT|REJECT OUT|LIMIT OUT|ALLOW FWD|DENY FWD|REJECT FWD|LIMIT FWD|ALLOW|DENY|REJECT|LIMIT)\s+(.*)"
        for line in output.split("\n"):
            match = re.match(pattern, line)
            if match:
                from_raw = match.group(4).strip()
                comment = ""
                if "#" in from_raw:
                    from_part, comment_part = from_raw.split("#", 1)
                    from_raw = from_part.strip()
                    comment = comment_part.strip()
                log_mode = ""
                log_match = re.search(r"\((log-all|log)\)", from_raw, flags=re.IGNORECASE)
                if log_match:
                    log_mode = log_match.group(1).lower()
                    from_raw = re.sub(r"\s*\((log-all|log)\)", "", from_raw, flags=re.IGNORECASE).strip()
                from_raw = re.sub(r"\s*\(out\)\s*$", "", from_raw, flags=re.IGNORECASE).strip()
                action_str = match.group(3).strip()
                to_raw, to_iface = _strip_iface_clause(match.group(2))
                if "FWD" in action_str.upper():
                    from_raw, in_interface = _strip_iface_clause(from_raw)
                    out_interface = to_iface
                elif "OUT" in action_str.upper():
                    in_interface = ""
                    out_interface = to_iface
                else:
                    in_interface = to_iface
                    out_interface = ""
                interface = in_interface or out_interface
                rules.append(
                    {
                        "id": match.group(1),
                        "to": to_raw,
                        "action": action_str,
                        "from": from_raw,
                        "interface": interface,
                        "in_interface": in_interface,
                        "out_interface": out_interface,
                        "log_mode": log_mode,
                        "comment": comment,
                        "raw": line,
                    }
                )
        return {"rules": rules, "rules_hash": _compute_rules_hash(rules)}
    except HTTPException:
        raise
    except OSError as exc:
        logger.warning("Could not read UFW rules (%s).", type(exc).__name__)
        return {"rules": [], "rules_hash": "", "error": "Failed to fetch rules. Check system logs."}


@router.get("/rules/hits")
async def get_rules_hits(user=current_user_dependency):
    rules_data = await get_rules(user=user)
    return await get_rule_hit_counters(rules_data.get("rules", []))


def _build_ufw_rule_args(
    action: str,
    port: str = "",
    proto: str = "",
    ip: str = "",
    comment: str = "",
    app: str = "",
    direction: str = "in",
    log_mode: str = "",
    src_ip: str = "",
    src_port: str = "",
    dst_ip: str = "",
    interface: str = "",
    in_interface: str = "",
    out_interface: str = "",
) -> list[str]:
    """Validate rule fields and build UFW CLI arguments."""
    raw_port = port if isinstance(port, str) else ""
    raw_src_port = src_port if isinstance(src_port, str) else ""
    raw_iface = interface if isinstance(interface, str) else ""
    raw_in_iface = in_interface if isinstance(in_interface, str) else ""
    raw_out_iface = out_interface if isinstance(out_interface, str) else ""
    clean_action = action.strip().lower()
    clean_port = raw_port.strip()
    clean_proto = proto.strip().lower() if isinstance(proto, str) else ""
    clean_ip = ip.strip() if isinstance(ip, str) else ""
    clean_src_ip = src_ip.strip() if isinstance(src_ip, str) else ""
    clean_src_port = raw_src_port.strip()
    clean_dst_ip = dst_ip.strip() if isinstance(dst_ip, str) else ""
    clean_comment = comment.strip() if isinstance(comment, str) else ""
    clean_app = app.strip() if isinstance(app, str) else ""
    clean_dir = direction.strip().lower() if isinstance(direction, str) else "in"
    clean_log = log_mode.strip().lower() if isinstance(log_mode, str) else ""
    clean_iface = raw_iface.strip()
    clean_in_iface = raw_in_iface.strip()
    clean_out_iface = raw_out_iface.strip()

    if clean_dir not in ("in", "out", "route"):
        raise HTTPException(status_code=400, detail="Direction must be 'in', 'out', or 'route'.")
    if clean_log not in ("", "log", "log-all"):
        raise HTTPException(status_code=400, detail="Log mode must be '', 'log', or 'log-all'.")
    if clean_action not in ["allow", "deny", "reject", "limit"]:
        raise HTTPException(status_code=400, detail="Action must be allow, deny, reject, or limit.")
    if not is_valid_interface(raw_iface) or not is_valid_interface(raw_in_iface) or not is_valid_interface(raw_out_iface):
        raise HTTPException(
            status_code=400,
            detail="Invalid Interface (use 1-15 letters, numbers, or _ . : -; 'lo' is not allowed).",
        )

    # Backwards compatibility for legacy single `ip` and `interface` fields
    if clean_ip:
        if clean_dir == "out" and not clean_dst_ip:
            clean_dst_ip = clean_ip
        elif clean_dir in ("in", "route") and not clean_src_ip:
            clean_src_ip = clean_ip
    if clean_dir == "in" and clean_iface and not clean_in_iface:
        clean_in_iface = clean_iface
    elif clean_dir == "out" and clean_iface and not clean_out_iface:
        clean_out_iface = clean_iface
    elif clean_dir != "route":
        if clean_dir == "in":
            clean_out_iface = ""
        else:
            clean_in_iface = ""
    has_iface = bool(clean_in_iface or clean_out_iface)

    if (
        not clean_app
        and not clean_port
        and not clean_src_port
        and not clean_src_ip
        and not clean_dst_ip
        and not has_iface
    ):
        raise HTTPException(
            status_code=400,
            detail="Specify a Service, Source/Destination IP, Source/Destination Port, or Interface.",
        )
    if not is_valid_ip(clean_src_ip):
        raise HTTPException(
            status_code=400,
            detail="Invalid Source IP/CIDR (e.g. 192.168.1.5 or 10.0.0.0/24).",
        )
    if not is_valid_ip(clean_dst_ip):
        raise HTTPException(
            status_code=400,
            detail="Invalid Destination IP/CIDR (e.g. 192.168.1.5 or 10.0.0.0/24).",
        )
    if clean_app:
        if len(clean_app) > 64 or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_app):
            raise HTTPException(status_code=400, detail="Invalid UFW application profile name.")
    else:
        if not is_valid_port(raw_port):
            raise HTTPException(
                status_code=400,
                detail="Invalid port (use 1-65535, a range like 8000:8010, or comma-separated like 80,443).",
            )
        if not is_valid_port(raw_src_port):
            raise HTTPException(
                status_code=400,
                detail="Invalid Source Port (use 1-65535, a range like 8000:8010, or comma-separated like 80,443).",
            )
        if not is_valid_proto(clean_proto):
            raise HTTPException(status_code=400, detail="Protocol must be TCP, UDP, or Any.")
        if (
            (clean_port and (":" in clean_port or "," in clean_port))
            or (clean_src_port and (":" in clean_src_port or "," in clean_src_port))
        ) and not clean_proto:
            raise HTTPException(
                status_code=400,
                detail="A protocol (TCP or UDP) is required when specifying a port range or multiple ports.",
            )
    if not is_valid_comment(clean_comment):
        raise HTTPException(
            status_code=400,
            detail="Comment must be 255 characters or fewer and cannot contain control characters.",
        )

    if clean_dir == "route":
        args = ["route", clean_action]
        if clean_in_iface:
            args.extend(["in", "on", clean_in_iface])
        if clean_out_iface:
            args.extend(["out", "on", clean_out_iface])
    else:
        args = [clean_action]
        if clean_iface:
            args.extend([clean_dir, "on", clean_iface])
        elif clean_dir == "out":
            args.append("out")
    if clean_log:
        args.append(clean_log)

    if clean_app:
        if has_iface or (clean_src_ip and clean_dst_ip):
            args.extend(["from", clean_src_ip or "any", "to", clean_dst_ip or "any", "app", clean_app])
        elif clean_dir == "out" and clean_dst_ip and not clean_src_ip:
            args.extend(["to", clean_dst_ip, "app", clean_app])
        elif clean_dir == "in" and clean_src_ip and not clean_dst_ip:
            args.extend(["from", clean_src_ip, "to", "any", "app", clean_app])
        elif clean_src_ip or clean_dst_ip:
            args.extend(["from", clean_src_ip or "any", "to", clean_dst_ip or "any", "app", clean_app])
        else:
            args.append(clean_app)
    else:
        if clean_dir != "route" and not has_iface and not clean_src_ip and not clean_src_port and not clean_dst_ip:
            if clean_port:
                target = clean_port if not clean_proto else f"{clean_port}/{clean_proto}"
                args.append(target)
        elif clean_dir == "in" and not has_iface and clean_src_ip and not clean_src_port and not clean_dst_ip:
            args.extend(["from", clean_src_ip])
            if clean_port:
                args.extend(["to", "any", "port", clean_port])
                if clean_proto:
                    args.extend(["proto", clean_proto])
        elif clean_dir == "out" and not has_iface and clean_dst_ip and not clean_src_ip and not clean_src_port:
            args.extend(["to", clean_dst_ip])
            if clean_port:
                args.extend(["port", clean_port])
                if clean_proto:
                    args.extend(["proto", clean_proto])
        elif clean_src_ip or clean_src_port or clean_dst_ip or clean_port:
            args.extend(["from", clean_src_ip or "any"])
            if clean_src_port:
                args.extend(["port", clean_src_port])
            args.extend(["to", clean_dst_ip or "any"])
            if clean_port:
                args.extend(["port", clean_port])
            if clean_proto:
                args.extend(["proto", clean_proto])

    if clean_comment:
        args.extend(["comment", clean_comment])

    try:
        validate_args(args)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    return args


def _expand_alias_rule_args(
    *,
    action: str,
    port: str,
    proto: str,
    comment: str,
    app: str,
    direction: str,
    log_mode: str,
    src_ip: str,
    src_port: str,
    dst_ip: str,
    interface: str,
    in_interface: str,
    out_interface: str,
    src_alias: str,
    dst_alias: str,
) -> list[list[str]]:
    src_entries = [src_ip]
    dst_entries = [dst_ip]
    tagged_comment = comment if isinstance(comment, str) else ""

    if src_alias:
        alias_obj = get_alias(src_alias)
        if alias_obj is None:
            raise HTTPException(status_code=404, detail=f"Alias '{src_alias}' not found.")
        src_entries = alias_obj["entries"]

    if dst_alias:
        alias_obj = get_alias(dst_alias)
        if alias_obj is None:
            raise HTTPException(status_code=404, detail=f"Alias '{dst_alias}' not found.")
        dst_entries = alias_obj["entries"]

    tagged_comment = attach_alias_tags(tagged_comment, src_alias=src_alias, dst_alias=dst_alias)

    if len(src_entries) * len(dst_entries) > 200:
        raise HTTPException(
            status_code=400,
            detail="Expanded alias combination exceeds maximum of 200 rules.",
        )

    return [
        _build_ufw_rule_args(
            action,
            port,
            proto,
            d_entry if direction == "out" else s_entry,
            tagged_comment,
            app,
            direction,
            log_mode,
            s_entry,
            src_port,
            d_entry,
            interface,
            in_interface,
            out_interface,
        )
        for s_entry in src_entries
        for d_entry in dst_entries
    ]


@router.post("/rule")
@protect_firewall_mutation
async def add_rule(
    action: str = Body(...),
    port: str = Body(""),
    proto: str = Body(""),
    ip: str = Body(""),
    comment: str = Body(""),
    app: str = Body(""),
    direction: str = Body("in"),
    log_mode: str = Body(""),
    src_ip: str = Body(""),
    src_port: str = Body(""),
    dst_ip: str = Body(""),
    interface: str = Body(""),
    in_interface: str = Body(""),
    out_interface: str = Body(""),
    src_alias: str = Body(""),
    dst_alias: str = Body(""),
    user=current_user_dependency,
):
    clean_src_alias = src_alias.strip() if isinstance(src_alias, str) else ""
    clean_dst_alias = dst_alias.strip() if isinstance(dst_alias, str) else ""

    if clean_src_alias or clean_dst_alias:
        args_batch = _expand_alias_rule_args(
            action=action,
            port=port,
            proto=proto,
            comment=comment if isinstance(comment, str) else "",
            app=app,
            direction=direction,
            log_mode=log_mode,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            interface=interface,
            in_interface=in_interface,
            out_interface=out_interface,
            src_alias=clean_src_alias,
            dst_alias=clean_dst_alias,
        )
        results = [await run_ufw(*batch_args) for batch_args in args_batch]
        log_action(
            user["username"],
            "ADD_RULE",
            f"Action: {action}, Target: {port if isinstance(port, str) else ''}, SrcAlias: {clean_src_alias}, DstAlias: {clean_dst_alias}, Count: {len(results)}",
        )
        return {"result": results[-1] if results else "", "expanded_count": len(results)}

    args = _build_ufw_rule_args(
        action,
        port,
        proto,
        ip,
        comment,
        app,
        direction,
        log_mode,
        src_ip,
        src_port,
        dst_ip,
        interface,
        in_interface,
        out_interface,
    )
    res = await run_ufw(*args)
    log_action(
        user["username"],
        "ADD_RULE",
        f"Action: {action}, Target: {port if isinstance(port, str) else ''}, Src: {(src_ip if isinstance(src_ip, str) else '') or (ip if isinstance(ip, str) else '')}:{src_port if isinstance(src_port, str) else ''}, Dst: {dst_ip if isinstance(dst_ip, str) else ''}, Comment: {comment.strip() if isinstance(comment, str) else ''}",
    )
    return {"result": res}


@router.put("/rule/{rule_id}")
@protect_firewall_mutation
async def edit_rule(
    rule_id: str,
    action: str = Body(...),
    port: str = Body(""),
    proto: str = Body(""),
    ip: str = Body(""),
    comment: str = Body(""),
    app: str = Body(""),
    direction: str = Body("in"),
    log_mode: str = Body(""),
    src_ip: str = Body(""),
    src_port: str = Body(""),
    dst_ip: str = Body(""),
    interface: str = Body(""),
    in_interface: str = Body(""),
    out_interface: str = Body(""),
    src_alias: str = Body(""),
    dst_alias: str = Body(""),
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    if not rule_id.isdigit() or int(rule_id) < 1:
        raise HTTPException(status_code=400, detail="Invalid ID")
    clean_src_alias = src_alias.strip() if isinstance(src_alias, str) else ""
    clean_dst_alias = dst_alias.strip() if isinstance(dst_alias, str) else ""

    if clean_src_alias or clean_dst_alias:
        args_batch = _expand_alias_rule_args(
            action=action,
            port=port,
            proto=proto,
            comment=comment if isinstance(comment, str) else "",
            app=app,
            direction=direction,
            log_mode=log_mode,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            interface=interface,
            in_interface=in_interface,
            out_interface=out_interface,
            src_alias=clean_src_alias,
            dst_alias=clean_dst_alias,
        )
        await _verify_expected_rules_hash(if_match, user)
        await run_ufw("--force", "delete", rule_id)
        results = []
        for idx, batch_args in enumerate(args_batch):
            try:
                results.append(await run_ufw("insert", str(int(rule_id) + idx), *batch_args))
            except HTTPException:
                results.append(await run_ufw(*batch_args))
        log_action(
            user["username"],
            "EDIT_RULE",
            f"ID: {rule_id}, Action: {action}, Target: {port if isinstance(port, str) else ''}, SrcAlias: {clean_src_alias}, DstAlias: {clean_dst_alias}, Count: {len(results)}",
        )
        return {"result": results[-1] if results else "", "expanded_count": len(results)}

    args = _build_ufw_rule_args(
        action,
        port,
        proto,
        ip,
        comment,
        app,
        direction,
        log_mode,
        src_ip,
        src_port,
        dst_ip,
        interface,
        in_interface,
        out_interface,
    )
    await _verify_expected_rules_hash(if_match, user)
    # Delete the old rule first, then insert at the original position (or append if it was last)
    await run_ufw("--force", "delete", rule_id)
    try:
        res = await run_ufw("insert", rule_id, *args)
    except HTTPException:
        res = await run_ufw(*args)
    log_action(
        user["username"],
        "EDIT_RULE",
        f"ID: {rule_id}, Action: {action}, Target: {port if isinstance(port, str) else ''}, Src: {(src_ip if isinstance(src_ip, str) else '') or (ip if isinstance(ip, str) else '')}:{src_port if isinstance(src_port, str) else ''}, Dst: {dst_ip if isinstance(dst_ip, str) else ''}, Comment: {comment.strip() if isinstance(comment, str) else ''}",
    )
    return {"result": res}


@router.delete("/rule/{rule_id}")
@protect_firewall_mutation
async def delete_rule(
    rule_id: str,
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    if not rule_id.isdigit():
        raise HTTPException(status_code=400, detail="Invalid ID")
    await _verify_expected_rules_hash(if_match, user)
    res = await run_ufw("--force", "delete", rule_id)
    log_action(user["username"], "DELETE_RULE", f"ID: {rule_id}")
    return {"result": res}


@router.post("/rule/{rule_id}/move")
@protect_firewall_mutation
async def move_rule(
    rule_id: str,
    direction: str | None = Body(None, embed=True),
    target_id: int | None = Body(None, embed=True),
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    if not rule_id.isdigit() or int(rule_id) < 1:
        raise HTTPException(status_code=400, detail="Invalid ID")

    clean_direction = direction if isinstance(direction, str) else None
    clean_target_id = (
        target_id if isinstance(target_id, int) and not isinstance(target_id, bool) else None
    )

    if clean_target_id is None and clean_direction not in ("up", "down"):
        raise HTTPException(status_code=400, detail="Invalid direction or target_id")

    rules_data = await get_rules(user=user)
    if isinstance(if_match, str) and if_match.strip():
        if rules_data.get("rules_hash") != if_match.strip().strip('"'):
            raise HTTPException(
                status_code=409,
                detail=(
                    "rules_conflict: Firewall rules changed on the server since you "
                    "loaded this view. Refresh and try again."
                ),
            )
    rules = rules_data.get("rules", [])
    idx = int(rule_id)
    if idx > len(rules):
        raise HTTPException(status_code=404, detail="Rule not found")

    if clean_target_id is not None:
        target_idx = clean_target_id
        if target_idx < 1 or target_idx > len(rules):
            raise HTTPException(status_code=400, detail="Target ID out of range")
        if target_idx == idx:
            raise HTTPException(status_code=400, detail="Rule is already at target position")
        move_label = f"target_id={target_idx}"
    else:
        target_idx = idx - 1 if clean_direction == "up" else idx + 1
        if target_idx < 1 or target_idx > len(rules):
            raise HTTPException(status_code=400, detail="Cannot move rule further")
        move_label = clean_direction

    rule_dict = _rule_to_export_dict(rules[idx - 1])
    args = _build_ufw_rule_args(
        rule_dict["action"],
        rule_dict["port"],
        rule_dict["proto"],
        rule_dict["ip"],
        rule_dict["comment"],
        rule_dict.get("app", ""),
        rule_dict.get("direction", "in"),
        rule_dict.get("log_mode", ""),
        rule_dict.get("src_ip", ""),
        rule_dict.get("src_port", ""),
        rule_dict.get("dst_ip", ""),
        rule_dict.get("interface", ""),
        rule_dict.get("in_interface", ""),
        rule_dict.get("out_interface", ""),
    )

    await run_ufw("--force", "delete", rule_id)
    try:
        res = await run_ufw("insert", str(target_idx), *args)
    except HTTPException:
        res = await run_ufw(*args)

    log_action(user["username"], "MOVE_RULE", f"ID: {rule_id} -> {target_idx} ({move_label})")
    return {"result": res}


@router.post("/ban")
@protect_firewall_mutation
async def ban_ip(
    ip: str = Body(..., embed=True),
    user=current_user_dependency,
):
    if not ip:
        raise HTTPException(status_code=400, detail="IP is required")
    if not is_valid_ip(ip):
        raise HTTPException(status_code=400, detail="Invalid IP format")
    res = await run_ufw("insert", "1", "deny", "from", ip)
    log_action(user["username"], "BAN_IP", ip)
    return {"result": res}


@router.post("/reset")
@protect_firewall_mutation
async def reset_firewall(user=current_user_dependency):
    if user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="Superadmin access required")
    res = await run_ufw("--force", "reset")
    log_action(user["username"], "RESET_UFW", "All rules cleared")
    return {"result": res}


def _parse_ufw_endpoint(raw: str, allow_app: bool = False) -> tuple[str, str, str, str]:
    """Parse a UFW 'To' or 'From' column string into (ip, port, proto, app)."""
    cleaned = re.sub(r"\s*\(v6\)\s*$", "", str(raw or ""), flags=re.IGNORECASE).strip()
    cleaned = re.sub(r"\s*\(out\)\s*$", "", cleaned, flags=re.IGNORECASE).strip()
    if not cleaned or cleaned.lower() == "anywhere":
        return "", "", "", ""

    ip_val = ""
    rest = cleaned
    first_tok = cleaned.split(None, 1)[0]
    if first_tok and is_valid_ip(first_tok):
        ip_val = first_tok
        rest = cleaned[len(first_tok) :].strip()

    port_val = ""
    proto_val = ""
    app_val = ""
    if rest and rest.lower() != "anywhere":
        if re.fullmatch(r"[0-9,:]+(?:/(?:tcp|udp))?", rest, flags=re.IGNORECASE):
            if "/" in rest:
                port_val, proto_val = [p.strip() for p in rest.split("/", 1)]
                proto_val = proto_val.lower()
            else:
                port_val = rest
        elif allow_app:
            app_val = rest
    return ip_val, port_val, proto_val, app_val


def _rule_to_export_dict(rule: dict) -> dict:
    action_upper = str(rule.get("action", "")).upper()
    action = "allow"
    if "DENY" in action_upper:
        action = "deny"
    elif "REJECT" in action_upper:
        action = "reject"
    elif "LIMIT" in action_upper:
        action = "limit"
    if "FWD" in action_upper:
        direction = "route"
    elif "OUT" in action_upper:
        direction = "out"
    else:
        direction = "in"

    src_ip, src_port, from_proto, _ = _parse_ufw_endpoint(rule.get("from", ""), allow_app=False)
    dst_ip, port, to_proto, app = _parse_ufw_endpoint(rule.get("to", ""), allow_app=True)
    proto = to_proto or from_proto

    in_iface = rule.get("in_interface", "")
    out_iface = rule.get("out_interface", "")
    if direction == "in" and not in_iface:
        in_iface = rule.get("interface", "")
    elif direction == "out" and not out_iface:
        out_iface = rule.get("interface", "")

    return {
        "action": action,
        "port": port,
        "proto": proto,
        "ip": dst_ip if direction == "out" else src_ip,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "interface": rule.get("interface", ""),
        "in_interface": in_iface,
        "out_interface": out_iface,
        "comment": rule.get("comment", ""),
        "app": app,
        "direction": direction,
        "log_mode": rule.get("log_mode", ""),
    }


def _rule_dict_to_args(r: dict) -> list[str]:
    return _build_ufw_rule_args(
        str(r.get("action", "allow")),
        str(r.get("port", "")),
        str(r.get("proto", "")),
        str(r.get("ip", "")),
        str(r.get("comment", "")),
        str(r.get("app", "")),
        str(r.get("direction", "in")),
        str(r.get("log_mode", "")),
        str(r.get("src_ip", "")),
        str(r.get("src_port", "")),
        str(r.get("dst_ip", "")),
        str(r.get("interface", "")),
        str(r.get("in_interface", "")),
        str(r.get("out_interface", "")),
    )


@router.get("/rules/disabled")
async def list_disabled_rules(user=current_user_dependency):
    return {"disabled_rules": load_disabled_rules()}


@router.get("/rules/inactive")
async def list_inactive_rules(user=current_user_dependency):
    return {"inactive_rules": load_inactive_rules()}


@router.put("/rules/inactive/{inactive_id}")
@protect_firewall_mutation
async def edit_inactive_rule(
    inactive_id: str,
    payload: dict = Body(...),
    user=current_user_dependency,
):
    item = get_inactive_rule(inactive_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Inactive rule not found")

    rule_dict = payload.get("rule") if isinstance(payload.get("rule"), dict) else payload
    args = _rule_dict_to_args(rule_dict)
    detach_schedule = bool(payload.get("detach_schedule", False))
    schedule_id = str(payload.get("schedule_id") or item.get("schedule_id") or "")

    if detach_schedule:
        # Detach this inactive rule from its schedule and immediately re-enable in UFW
        schedules = load_schedules()
        changed = False
        for s in schedules:
            before = len(s.get("rules") or [])
            s["rules"] = [
                b for b in (s.get("rules") or []) if b.get("inactive_rule_id") != inactive_id
            ]
            if len(s["rules"]) != before:
                changed = True
        if changed:
            save_schedules(schedules)
        await run_ufw(*args)
        remove_inactive_rule(inactive_id)
        log_action(user["username"], "ACTIVATE_INACTIVE_RULE", f"InactiveID: {inactive_id}")
        return {"status": "activated"}

    updated = update_inactive_rule(inactive_id, rule_export=rule_dict)
    sched_payload = payload.get("schedule")
    if isinstance(sched_payload, dict):
        schedules = load_schedules()
        # Update binding rule and optionally switch/update schedule
        for s in schedules:
            for b in s.get("rules") or []:
                if b.get("inactive_rule_id") == inactive_id:
                    b["rule"] = rule_dict
        target_sched = next(
            (
                s
                for s in schedules
                if (schedule_id and s.get("id") == schedule_id)
                or any(b.get("inactive_rule_id") == inactive_id for b in (s.get("rules") or []))
            ),
            None,
        )
        if target_sched is not None and sched_payload.get("name"):
            try:
                clean_name, clean_days, clean_start, clean_end, clean_exp = validate_schedule_fields(
                    sched_payload.get("name", ""),
                    sched_payload.get("days", []),
                    sched_payload.get("start_time", ""),
                    sched_payload.get("end_time", ""),
                    sched_payload.get("expires_at"),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            target_sched["name"] = clean_name
            target_sched["enabled"] = bool(sched_payload.get("enabled", True))
            target_sched["days"] = clean_days
            target_sched["start_time"] = clean_start
            target_sched["end_time"] = clean_end
            target_sched["expires_at"] = clean_exp
        save_schedules(schedules)
        await reconcile_schedules_once()

    log_action(user["username"], "EDIT_INACTIVE_RULE", f"InactiveID: {inactive_id}")
    return {"inactive_rule": updated}


@router.delete("/rules/inactive/{inactive_id}")
async def delete_inactive_rule_entry(inactive_id: str, user=current_user_dependency):
    item = get_inactive_rule(inactive_id)
    if item is None or not remove_inactive_rule(inactive_id):
        raise HTTPException(status_code=404, detail="Inactive rule not found")
    schedules = load_schedules()
    changed = False
    for s in schedules:
        before = len(s.get("rules") or [])
        s["rules"] = [
            b for b in (s.get("rules") or []) if b.get("inactive_rule_id") != inactive_id
        ]
        if len(s["rules"]) != before:
            changed = True
    if changed:
        save_schedules(schedules)
    log_action(user["username"], "DELETE_INACTIVE_RULE", f"InactiveID: {inactive_id}")
    return {"deleted": True, "id": inactive_id}


@router.post("/rule/{rule_id}/disable")
@protect_firewall_mutation
async def disable_rule(
    rule_id: str,
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    if not rule_id.isdigit() or int(rule_id) < 1:
        raise HTTPException(status_code=400, detail="Invalid ID")
    await _verify_expected_rules_hash(if_match, user)

    rules_data = await get_rules(user=user)
    rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []
    target = next((r for r in rules if str(r.get("id")) == rule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Rule not found")

    rule_export = _rule_to_export_dict(target)
    await run_ufw("--force", "delete", rule_id)
    after_data = await get_rules(user=user)
    after_hash = after_data.get("rules_hash", "") if isinstance(after_data, dict) else ""

    record = add_disabled_rule(
        rule_export=rule_export,
        summary=target,
        original_position=int(rule_id),
        disabled_rules_hash=after_hash,
        username=user["username"],
    )
    log_action(user["username"], "DISABLE_RULE", f"ID: {rule_id}, DisabledID: {record['id']}")
    return {"disabled_rule": record}


@router.post("/rules/disabled/{disabled_id}/enable")
@protect_firewall_mutation
async def enable_disabled_rule(
    disabled_id: str,
    confirm_append: bool = Body(False, embed=True),
    user=current_user_dependency,
):
    item = get_disabled_rule(disabled_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Disabled rule not found")

    args = _rule_dict_to_args(item["rule"])
    rules_data = await get_rules(user=user)
    current_hash = rules_data.get("rules_hash", "") if isinstance(rules_data, dict) else ""
    saved_hash = str(item.get("disabled_rules_hash") or "")
    orig_pos = int(item.get("original_position") or 1)

    if current_hash == saved_hash and orig_pos >= 1:
        try:
            res = await run_ufw("insert", str(orig_pos), *args)
        except HTTPException:
            res = await run_ufw(*args)
        mode = "inserted"
    elif confirm_append:
        res = await run_ufw(*args)
        mode = "appended"
    else:
        raise HTTPException(
            status_code=409,
            detail=(
                "position_changed: Firewall rules changed since this rule was disabled; "
                "re-enabling will append it to the bottom."
            ),
        )

    remove_disabled_rule(disabled_id)
    log_action(user["username"], "ENABLE_RULE", f"DisabledID: {disabled_id}, Mode: {mode}")
    return {"result": res, "mode": mode}


@router.delete("/rules/disabled/{disabled_id}")
async def delete_disabled_rule_entry(disabled_id: str, user=current_user_dependency):
    if not remove_disabled_rule(disabled_id):
        raise HTTPException(status_code=404, detail="Disabled rule not found")
    log_action(user["username"], "DELETE_DISABLED_RULE", f"DisabledID: {disabled_id}")
    return {"deleted": True, "id": disabled_id}


@router.post("/rules/bulk-delete")
@protect_firewall_mutation
async def bulk_delete_rules(
    rule_ids: list[int] = Body(..., embed=True),
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    clean_ids = sorted({int(rid) for rid in rule_ids if isinstance(rid, int) and not isinstance(rid, bool) and rid >= 1}, reverse=True)
    if not clean_ids:
        raise HTTPException(status_code=400, detail="Select at least one valid rule ID.")
    await _verify_expected_rules_hash(if_match, user)
    for rid in clean_ids:
        await run_ufw("--force", "delete", str(rid))
    log_action(user["username"], "BULK_DELETE_RULES", f"IDs: {clean_ids}")
    return {"deleted": len(clean_ids)}


@router.post("/rules/bulk-disable")
@protect_firewall_mutation
async def bulk_disable_rules(
    rule_ids: list[int] = Body(..., embed=True),
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    clean_ids = sorted({int(rid) for rid in rule_ids if isinstance(rid, int) and not isinstance(rid, bool) and rid >= 1}, reverse=True)
    if not clean_ids:
        raise HTTPException(status_code=400, detail="Select at least one valid rule ID.")
    await _verify_expected_rules_hash(if_match, user)

    rules_data = await get_rules(user=user)
    rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []
    by_id = {str(r.get("id")): r for r in rules}
    missing = [rid for rid in clean_ids if str(rid) not in by_id]
    if missing:
        raise HTTPException(status_code=404, detail=f"Rule(s) not found: {missing}")

    staged: list[tuple[int, dict, dict]] = []
    for rid in clean_ids:
        target = by_id[str(rid)]
        staged.append((rid, target, _rule_to_export_dict(target)))

    for rid, _target, _exp in staged:
        await run_ufw("--force", "delete", str(rid))

    after_data = await get_rules(user=user)
    after_hash = after_data.get("rules_hash", "") if isinstance(after_data, dict) else ""
    created = []
    for rid, target, exp in staged:
        created.append(
            add_disabled_rule(
                rule_export=exp,
                summary=target,
                original_position=rid,
                disabled_rules_hash=after_hash,
                username=user["username"],
            )
        )
    log_action(user["username"], "BULK_DISABLE_RULES", f"IDs: {clean_ids}")
    return {"disabled": len(created), "disabled_rules": created}


@router.get("/rules/export")
async def export_rules(user=current_user_dependency):
    data = await get_rules(user=user)
    exported = [_rule_to_export_dict(r) for r in data.get("rules", [])]
    return {
        "rules": exported,
        "disabled_rules": load_disabled_rules(),
        "inactive_rules": load_inactive_rules(),
        "schedules": load_schedules(),
    }


@router.post("/rules/import")
@protect_firewall_mutation
async def import_rules(
    rules: list[dict] = Body(...),
    enable_after: bool = Body(False),
    disabled_rules: list[dict] | None = Body(None),
    inactive_rules: list[dict] | None = Body(None),
    schedules: list[dict] | None = Body(None),
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    if user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="Superadmin access required")
    await _verify_expected_rules_hash(if_match, user)
    validated_args = [_rule_dict_to_args(r) for r in rules]

    validated_disabled: list[dict] = []
    if isinstance(disabled_rules, list):
        for idx, item in enumerate(disabled_rules):
            if not isinstance(item, dict) or not isinstance(item.get("rule"), dict):
                raise HTTPException(status_code=400, detail=f"Invalid disabled_rules entry at index {idx}.")
            _rule_dict_to_args(item["rule"])
            validated_disabled.append(
                {
                    "id": str(item.get("id") or f"imp_{idx}"),
                    "rule": item["rule"],
                    "original_position": int(item.get("original_position") or 1),
                    "disabled_rules_hash": str(item.get("disabled_rules_hash") or ""),
                    "disabled_at": str(item.get("disabled_at") or ""),
                    "disabled_by": str(item.get("disabled_by") or user["username"]),
                    "to": str(item.get("to") or ""),
                    "action": str(item.get("action") or ""),
                    "from": str(item.get("from") or ""),
                    "interface": str(item.get("interface") or ""),
                    "in_interface": str(item.get("in_interface") or ""),
                    "out_interface": str(item.get("out_interface") or ""),
                    "log_mode": str(item.get("log_mode") or ""),
                    "comment": str(item.get("comment") or ""),
                }
            )

    validated_inactive: list[dict] = []
    if isinstance(inactive_rules, list):
        for idx, item in enumerate(inactive_rules):
            if not isinstance(item, dict) or not isinstance(item.get("rule"), dict):
                raise HTTPException(status_code=400, detail=f"Invalid inactive_rules entry at index {idx}.")
            _rule_dict_to_args(item["rule"])
            validated_inactive.append(
                {
                    "id": str(item.get("id") or f"inact_{idx}"),
                    "rule": item["rule"],
                    "original_position": int(item.get("original_position") or 1),
                    "inactive_rules_hash": str(item.get("inactive_rules_hash") or ""),
                    "schedule_id": str(item.get("schedule_id") or ""),
                    "inactivated_at": str(item.get("inactivated_at") or ""),
                    "inactivated_by": str(item.get("inactivated_by") or user["username"]),
                    "to": str(item.get("to") or ""),
                    "action": str(item.get("action") or ""),
                    "from": str(item.get("from") or ""),
                    "interface": str(item.get("interface") or ""),
                    "in_interface": str(item.get("in_interface") or ""),
                    "out_interface": str(item.get("out_interface") or ""),
                    "log_mode": str(item.get("log_mode") or ""),
                    "comment": str(item.get("comment") or ""),
                }
            )

    validated_schedules: list[dict] = []
    if isinstance(schedules, list):
        for idx, item in enumerate(schedules):
            if not isinstance(item, dict):
                raise HTTPException(status_code=400, detail=f"Invalid schedules entry at index {idx}.")
            try:
                clean_name, clean_days, clean_start, clean_end, clean_exp = validate_schedule_fields(
                    item.get("name", ""),
                    item.get("days", []),
                    item.get("start_time", ""),
                    item.get("end_time", ""),
                    item.get("expires_at"),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid schedule at index {idx}: {exc}")
            raw_bindings = item.get("rules")
            bindings: list[dict] = []
            if isinstance(raw_bindings, list):
                for b in raw_bindings:
                    if not isinstance(b, dict) or not isinstance(b.get("rule"), dict):
                        raise HTTPException(status_code=400, detail=f"Invalid schedule rule binding at index {idx}.")
                    _rule_dict_to_args(b["rule"])
                    bindings.append({"rule": b["rule"], "inactive_rule_id": b.get("inactive_rule_id")})
            elif isinstance(item.get("rule"), dict):
                _rule_dict_to_args(item["rule"])
                bindings.append({"rule": item["rule"], "inactive_rule_id": item.get("inactive_rule_id")})
            else:
                raise HTTPException(status_code=400, detail=f"Invalid schedules entry at index {idx}.")
            validated_schedules.append(
                {
                    "id": str(item.get("id") or f"sched_{idx}"),
                    "name": clean_name,
                    "enabled": bool(item.get("enabled", True)),
                    "days": clean_days,
                    "start_time": clean_start,
                    "end_time": clean_end,
                    "expires_at": clean_exp,
                    "rules": bindings,
                    "last_state": item.get("last_state"),
                    "last_transition_at": str(item.get("last_transition_at") or ""),
                    "created_by": str(item.get("created_by") or user["username"]),
                    "created_at": str(item.get("created_at") or ""),
                }
            )

    await run_ufw("--force", "reset")
    for args in validated_args:
        await run_ufw(*args)
    if enable_after:
        await run_ufw("--force", "enable")
    save_disabled_rules(validated_disabled)
    if isinstance(inactive_rules, list):
        save_inactive_rules(validated_inactive)
    if isinstance(schedules, list):
        save_schedules(validated_schedules)

    log_action(
        user["username"],
        "IMPORT_RULES",
        f"Count: {len(validated_args)}, Disabled: {len(validated_disabled)}, Enable: {enable_after}",
    )
    result = {
        "imported": len(validated_args),
        "enabled": enable_after,
    }
    if isinstance(disabled_rules, list):
        result["disabled_imported"] = len(validated_disabled)
    if isinstance(inactive_rules, list):
        result["inactive_imported"] = len(validated_inactive)
    if isinstance(schedules, list):
        result["schedules_imported"] = len(validated_schedules)
    return result


@router.get("/logging")
async def get_logging_status(user=current_user_dependency):
    try:
        output = await run_ufw("status", "verbose")
    except (HTTPException, OSError):
        return {"enabled": False, "level": "off"}

    match = re.search(r"^Logging:\s*(.+)$", output, re.MULTILINE | re.IGNORECASE)
    if not match:
        return {"enabled": False, "level": "off"}

    val = match.group(1).strip().lower()
    if val == "off":
        return {"enabled": False, "level": "off"}

    level_match = re.search(r"\((\w+)\)", val)
    level = level_match.group(1) if level_match else "low"
    return {"enabled": True, "level": level}


@router.post("/logging")
@protect_firewall_mutation
async def set_logging_level(
    level: str = Body(..., embed=True),
    user=current_user_dependency,
):
    if user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="Superadmin access required")
    clean_level = level.strip().lower()
    if clean_level not in {"off", "low", "medium", "high", "full"}:
        raise HTTPException(status_code=400, detail="Invalid logging level")
    res = await run_ufw("logging", clean_level)
    log_action(user["username"], "SET_LOGGING", clean_level)
    return {"result": res, "level": clean_level}


@router.post("/default")
@protect_firewall_mutation
async def set_default_policy(
    direction: str = Body(..., embed=True),
    policy: str = Body(..., embed=True),
    user=current_user_dependency,
):
    if user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="Superadmin access required")
    clean_direction = direction.strip().lower()
    clean_policy = policy.strip().lower()
    if clean_direction not in {"incoming", "outgoing", "routed"}:
        raise HTTPException(status_code=400, detail="Invalid default direction")
    if clean_policy not in {"allow", "deny", "reject"}:
        raise HTTPException(status_code=400, detail="Invalid default policy")
    res = await run_ufw("default", clean_policy, clean_direction)
    log_action(user["username"], "SET_DEFAULT", f"{clean_direction}={clean_policy}")
    return {"result": res, "direction": clean_direction, "policy": clean_policy}


@router.get("/system-info")
async def get_system_info(user=current_user_dependency):
    ufw_version = "unknown"
    try:
        ver_out = await run_ufw("--version")
        if ver_out:
            ufw_version = ver_out.splitlines()[0].strip()
    except (HTTPException, OSError):
        pass

    ufw_status = "unknown"
    ufw_logging = "off"
    defaults = {"incoming": "unknown", "outgoing": "unknown", "routed": "unknown"}
    try:
        verbose_out = await run_ufw("status", "verbose")
        status_match = re.search(r"^Status:\s*(\w+)", verbose_out, re.MULTILINE | re.IGNORECASE)
        if status_match:
            ufw_status = status_match.group(1).lower()
        log_match = re.search(r"^Logging:\s*(.+)$", verbose_out, re.MULTILINE | re.IGNORECASE)
        if log_match:
            ufw_logging = log_match.group(1).strip()
        def_match = re.search(r"^Default:\s*(.+)$", verbose_out, re.MULTILINE | re.IGNORECASE)
        if def_match:
            def_str = def_match.group(1).lower()
            for key in ("incoming", "outgoing", "routed"):
                m = re.search(rf"(\w+)\s*\({key}\)", def_str)
                if m:
                    defaults[key] = m.group(1)
    except (HTTPException, OSError):
        pass

    return {
        "ufw": {
            "version": ufw_version,
            "status": ufw_status,
            "logging": ufw_logging,
            "defaults": defaults,
        },
    }


RAW_UFW_PRESETS: list[dict[str, Any]] = [
    {"id": "status_verbose", "label": "status verbose", "args": ["status", "verbose"]},
    {"id": "status_numbered", "label": "status numbered", "args": ["status", "numbered"]},
    {"id": "show_raw", "label": "show raw", "args": ["show", "raw"]},
    {"id": "show_added", "label": "show added", "args": ["show", "added"]},
    {"id": "show_listening", "label": "show listening", "args": ["show", "listening"]},
    {"id": "show_builtins", "label": "show builtins", "args": ["show", "builtins"]},
    {"id": "show_before_rules", "label": "show before-rules", "args": ["show", "before-rules"]},
    {"id": "show_user_rules", "label": "show user-rules", "args": ["show", "user-rules"]},
    {"id": "show_after_rules", "label": "show after-rules", "args": ["show", "after-rules"]},
    {"id": "show_logging_rules", "label": "show logging-rules", "args": ["show", "logging-rules"]},
    {"id": "app_list", "label": "app list", "args": ["app", "list"]},
    {"id": "version", "label": "--version", "args": ["--version"]},
]

_RAW_PRESET_MAP: dict[str, dict[str, Any]] = {p["id"]: p for p in RAW_UFW_PRESETS}


class RawUfwRequest(BaseModel):
    preset: str = Field(..., min_length=1, max_length=32)


@router.get("/ufw/raw-presets")
async def get_raw_ufw_presets(_user=current_user_dependency):
    return {
        "presets": [
            {"id": p["id"], "label": p["label"], "command": f"ufw {p['label']}"}
            for p in RAW_UFW_PRESETS
        ]
    }


@router.post("/ufw/raw")
async def run_raw_ufw_readonly(data: RawUfwRequest, _user=current_user_dependency):
    preset = _RAW_PRESET_MAP.get(data.preset.strip())
    if preset is None:
        raise HTTPException(status_code=400, detail="Unknown read-only UFW preset.")
    t0 = time.monotonic()
    output = await run_ufw(*preset["args"])
    duration_ms = round((time.monotonic() - t0) * 1000, 1)
    return {
        "preset": preset["id"],
        "command": f"ufw {preset['label']}",
        "output": output or "",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": duration_ms,
    }
