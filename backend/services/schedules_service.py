"""Reusable time-based UFW rule schedules backed by /app/data/rule_schedules.json."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from backend.services import filesystem_service, inactive_rules_service
from backend.services.database_service import log_action
from backend.services.metrics_service import track_background_task
from backend.services.recovery_guard import (
    has_unresolved_recovery_marker,
    recovery_state_lock,
)

logger = logging.getLogger("ufw-gui.schedules")

_TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


def _schedules_file_path() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "rule_schedules.json")


def _normalize_schedule(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize legacy 1:1 schedule records into reusable multi-rule `rules` format."""
    if not isinstance(item, dict):
        return {}
    bindings: list[dict[str, Any]] = []
    if isinstance(item.get("rules"), list):
        for b in item["rules"]:
            if isinstance(b, dict) and isinstance(b.get("rule"), dict):
                bindings.append(
                    {
                        "rule": b["rule"],
                        "inactive_rule_id": b.get("inactive_rule_id"),
                    }
                )
    elif isinstance(item.get("rule"), dict):
        bindings.append(
            {
                "rule": item["rule"],
                "inactive_rule_id": item.get("inactive_rule_id") or item.get("disabled_rule_id"),
            }
        )
    out = {**item, "rules": bindings}
    out.pop("rule", None)
    out.pop("inactive_rule_id", None)
    out.pop("disabled_rule_id", None)
    return out


def load_schedules() -> list[dict[str, Any]]:
    path = _schedules_file_path()
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, list):
            return []
        return [_normalize_schedule(item) for item in data if isinstance(item, dict)]
    except (OSError, ValueError) as exc:
        logger.warning("Could not load rule schedules (%s).", type(exc).__name__)
        return []


def save_schedules(items: list[dict[str, Any]]) -> None:
    normalized = [_normalize_schedule(item) for item in items if isinstance(item, dict)]
    path = _schedules_file_path()
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".sched-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(normalized, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def validate_schedule_fields(
    name: str,
    days: list[int],
    start_time: str,
    end_time: str,
    expires_at: str | None = None,
) -> tuple[str, list[int], str, str, str]:
    clean_name = str(name or "").strip()
    if not clean_name or len(clean_name) > 80:
        raise ValueError("Schedule name must be 1–80 characters.")
    if any(ch in clean_name for ch in ("\r", "\n", "\x00")):
        raise ValueError("Schedule name contains invalid characters.")

    clean_days = sorted({int(d) for d in days if isinstance(d, int) and not isinstance(d, bool) and 0 <= d <= 6})
    if not clean_days:
        raise ValueError("Select at least one day of the week (0=Mon .. 6=Sun).")

    clean_start = str(start_time or "").strip()
    clean_end = str(end_time or "").strip()
    if not _TIME_RE.fullmatch(clean_start) or not _TIME_RE.fullmatch(clean_end):
        raise ValueError("Start and end times must be in HH:MM 24-hour format.")

    clean_exp = str(expires_at or "").strip()
    if clean_exp:
        try:
            datetime.fromisoformat(clean_exp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Invalid expires_at ISO timestamp.") from exc

    return clean_name, clean_days, clean_start, clean_end, clean_exp


def evaluate_schedule_window(
    schedule: dict[str, Any],
    now_dt: datetime | None = None,
) -> tuple[str, bool]:
    """Return (status, expired) where status is 'active' | 'inactive' | 'expired'."""
    if not schedule.get("enabled", True):
        return "inactive", False

    current = now_dt or datetime.now().astimezone()
    expires_raw = str(schedule.get("expires_at") or "").strip()
    if expires_raw:
        try:
            exp_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=current.tzinfo)
            if current >= exp_dt:
                return "expired", True
        except ValueError:
            pass

    days = set(schedule.get("days") or [])
    start_str = str(schedule.get("start_time") or "00:00")
    end_str = str(schedule.get("end_time") or "23:59")
    if not _TIME_RE.fullmatch(start_str) or not _TIME_RE.fullmatch(end_str):
        return "inactive", False

    sh, sm = (int(x) for x in start_str.split(":"))
    eh, em = (int(x) for x in end_str.split(":"))
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    now_m = current.hour * 60 + current.minute
    today = current.weekday()
    yesterday = (today - 1) % 7

    if start_m == end_m:
        in_window = today in days
    elif start_m < end_m:
        in_window = today in days and start_m <= now_m < end_m
    else:
        in_window = (today in days and now_m >= start_m) or (yesterday in days and now_m < end_m)

    return ("active" if in_window else "inactive"), False


def _norm_rule(rule: dict[str, Any]) -> dict[str, str]:
    keys = (
        "action",
        "port",
        "proto",
        "ip",
        "src_ip",
        "src_port",
        "dst_ip",
        "interface",
        "in_interface",
        "out_interface",
        "comment",
        "app",
        "direction",
        "log_mode",
    )
    return {k: str(rule.get(k) or "").strip() for k in keys}


async def reconcile_schedules_once(now_dt: datetime | None = None) -> int:
    """Evaluate all enabled reusable schedules and apply UFW enable/disable transitions."""
    schedules = load_schedules()
    if not schedules:
        return 0

    from backend.routers import ufw_router

    transitions = 0
    sys_user = {"username": "scheduler", "role": "superadmin"}

    async with recovery_state_lock():
        if has_unresolved_recovery_marker():
            return 0

        rules_data = await ufw_router.get_rules(user=sys_user)
        active_rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []
        current_hash = str(rules_data.get("rules_hash") or "")
        changed_schedules = False

        for sched in schedules:
            if not sched.get("enabled", True):
                continue
            bindings = sched.get("rules") or []
            if not bindings:
                continue

            desired_state, expired = evaluate_schedule_window(sched, now_dt=now_dt)

            if desired_state == "active":
                for binding in bindings:
                    target_rule = binding.get("rule")
                    if not isinstance(target_rule, dict):
                        continue
                    norm_target = _norm_rule(target_rule)
                    matched_active = next(
                        (
                            r
                            for r in active_rules
                            if _norm_rule(ufw_router._rule_to_export_dict(r)) == norm_target
                        ),
                        None,
                    )
                    if matched_active is None:
                        args = ufw_router._rule_dict_to_args(target_rule)
                        inact_id = binding.get("inactive_rule_id")
                        inact_item = (
                            inactive_rules_service.get_inactive_rule(str(inact_id))
                            if inact_id
                            else None
                        )
                        if (
                            inact_item is not None
                            and str(inact_item.get("inactive_rules_hash") or "") == current_hash
                        ):
                            orig_pos = int(inact_item.get("original_position") or 1)
                            try:
                                await ufw_router.run_ufw("insert", str(orig_pos), *args)
                            except HTTPException:
                                await ufw_router.run_ufw(*args)
                        else:
                            await ufw_router.run_ufw(*args)
                        if inact_item is not None:
                            inactive_rules_service.remove_inactive_rule(str(inact_id))
                        binding["inactive_rule_id"] = None
                        sched["last_state"] = "active"
                        sched["last_transition_at"] = datetime.now(timezone.utc).isoformat()
                        changed_schedules = True
                        transitions += 1
                        log_action("scheduler", "SCHEDULE_ENABLE", f"Schedule: {sched.get('name')}")
                        rules_data = await ufw_router.get_rules(user=sys_user)
                        active_rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []
                        current_hash = str(rules_data.get("rules_hash") or "")
                    elif sched.get("last_state") != "active" or binding.get("inactive_rule_id"):
                        binding["inactive_rule_id"] = None
                        sched["last_state"] = "active"
                        changed_schedules = True
            else:
                for binding in bindings:
                    target_rule = binding.get("rule")
                    if not isinstance(target_rule, dict):
                        continue
                    norm_target = _norm_rule(target_rule)
                    matched_active = next(
                        (
                            r
                            for r in active_rules
                            if _norm_rule(ufw_router._rule_to_export_dict(r)) == norm_target
                        ),
                        None,
                    )
                    if matched_active is not None:
                        rid = str(matched_active.get("id"))
                        await ufw_router.run_ufw("--force", "delete", rid)
                        after_data = await ufw_router.get_rules(user=sys_user)
                        after_hash = str(after_data.get("rules_hash") or "")
                        rec = inactive_rules_service.add_inactive_rule(
                            rule_export=target_rule,
                            summary=matched_active,
                            original_position=int(rid) if rid.isdigit() else 1,
                            inactive_rules_hash=after_hash,
                            schedule_id=str(sched.get("id") or ""),
                            username="scheduler",
                        )
                        binding["inactive_rule_id"] = rec["id"]
                        sched["last_transition_at"] = datetime.now(timezone.utc).isoformat()
                        changed_schedules = True
                        transitions += 1
                        log_action("scheduler", "SCHEDULE_DISABLE", f"Schedule: {sched.get('name')}")
                        active_rules = after_data.get("rules", []) if isinstance(after_data, dict) else []
                        current_hash = after_hash

                if expired:
                    sched["enabled"] = False
                    sched["last_state"] = "expired"
                    changed_schedules = True
                elif sched.get("last_state") != "inactive":
                    sched["last_state"] = "inactive"
                    changed_schedules = True

        if changed_schedules:
            save_schedules(schedules)
    try:
        from backend.services.blocklists_service import reconcile_blocklist_iptables

        await reconcile_blocklist_iptables()
    except Exception:
        pass
    return transitions


async def start_rule_scheduler():
    """Every 30s, evaluate active rule schedules and enable/disable rules accordingly."""
    while True:
        await asyncio.sleep(30)
        try:
            async with track_background_task("rule_scheduler"):
                await reconcile_schedules_once()
        except Exception as exc:
            logger.warning("Rule scheduler tick failed (%s).", type(exc).__name__)
