"""Persistence for schedule-inactive UFW rules stored in /app/data/inactive_rules.json."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.services import filesystem_service

logger = logging.getLogger("ufw-gui.inactive_rules")


def _inactive_rules_path() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "inactive_rules.json")


def load_inactive_rules() -> list[dict[str, Any]]:
    path = _inactive_rules_path()
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (OSError, ValueError) as exc:
        logger.warning("Could not load inactive rules (%s).", type(exc).__name__)
        return []


def save_inactive_rules(items: list[dict[str, Any]]) -> None:
    path = _inactive_rules_path()
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".inactive-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(items, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def get_inactive_rule(inactive_id: str) -> dict[str, Any] | None:
    for item in load_inactive_rules():
        if item.get("id") == inactive_id:
            return item
    return None


def add_inactive_rule(
    *,
    rule_export: dict[str, Any],
    summary: dict[str, Any],
    original_position: int,
    inactive_rules_hash: str,
    schedule_id: str = "",
    username: str = "scheduler",
) -> dict[str, Any]:
    record = {
        "id": uuid.uuid4().hex[:12],
        "rule": rule_export,
        "original_position": original_position,
        "inactive_rules_hash": inactive_rules_hash,
        "schedule_id": schedule_id,
        "inactivated_at": datetime.now(timezone.utc).isoformat(),
        "inactivated_by": username,
        "to": summary.get("to", ""),
        "action": summary.get("action", ""),
        "from": summary.get("from", ""),
        "interface": summary.get("interface", ""),
        "in_interface": summary.get("in_interface", ""),
        "out_interface": summary.get("out_interface", ""),
        "log_mode": summary.get("log_mode", ""),
        "comment": summary.get("comment", ""),
    }
    items = load_inactive_rules()
    items.append(record)
    save_inactive_rules(items)
    return record


def update_inactive_rule(
    inactive_id: str,
    *,
    rule_export: dict[str, Any],
) -> dict[str, Any] | None:
    items = load_inactive_rules()
    target = next((i for i in items if i.get("id") == inactive_id), None)
    if target is None:
        return None
    target["rule"] = rule_export
    target["action"] = str(rule_export.get("action", "")).upper()
    target["to"] = rule_export.get("app") or (
        f"{rule_export.get('port')}/{rule_export.get('proto')}"
        if rule_export.get("port") and rule_export.get("proto")
        else rule_export.get("port") or "-"
    )
    target["from"] = rule_export.get("src_ip") or rule_export.get("ip") or "Anywhere"
    target["interface"] = rule_export.get("interface", "")
    target["in_interface"] = rule_export.get("in_interface", "")
    target["out_interface"] = rule_export.get("out_interface", "")
    target["log_mode"] = rule_export.get("log_mode", "")
    target["comment"] = rule_export.get("comment", "")
    save_inactive_rules(items)
    return target


def remove_inactive_rule(inactive_id: str) -> bool:
    items = load_inactive_rules()
    remaining = [item for item in items if item.get("id") != inactive_id]
    if len(remaining) == len(items):
        return False
    save_inactive_rules(remaining)
    return True
