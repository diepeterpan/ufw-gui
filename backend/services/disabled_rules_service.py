"""Persistence for disabled UFW rules under /app/data/disabled_rules.json."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.services import filesystem_service


def _disabled_rules_file_path() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "disabled_rules.json")


def load_disabled_rules() -> list[dict[str, Any]]:
    path = _disabled_rules_file_path()
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("disabled_rules"), list):
            return [
                r
                for r in data["disabled_rules"]
                if isinstance(r, dict) and r.get("id") and isinstance(r.get("rule"), dict)
            ]
    except (OSError, ValueError):
        return []
    return []


def save_disabled_rules(items: list[dict[str, Any]]) -> None:
    data_dir = filesystem_service.DATA_DIR
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(dir=data_dir, prefix="disabled_rules_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"disabled_rules": items}, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, _disabled_rules_file_path())
    except BaseException:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def get_disabled_rule(disabled_id: str) -> dict[str, Any] | None:
    for item in load_disabled_rules():
        if item.get("id") == disabled_id:
            return item
    return None


def add_disabled_rule(
    *,
    rule_export: dict[str, Any],
    summary: dict[str, Any],
    original_position: int,
    disabled_rules_hash: str,
    username: str,
) -> dict[str, Any]:
    record = {
        "id": uuid.uuid4().hex[:12],
        "rule": rule_export,
        "original_position": original_position,
        "disabled_rules_hash": disabled_rules_hash,
        "disabled_at": datetime.now(timezone.utc).isoformat(),
        "disabled_by": username,
        "to": summary.get("to", ""),
        "action": summary.get("action", ""),
        "from": summary.get("from", ""),
        "interface": summary.get("interface", ""),
        "in_interface": summary.get("in_interface", ""),
        "out_interface": summary.get("out_interface", ""),
        "log_mode": summary.get("log_mode", ""),
        "comment": summary.get("comment", ""),
    }
    items = load_disabled_rules()
    items.append(record)
    save_disabled_rules(items)
    return record


def remove_disabled_rule(disabled_id: str) -> bool:
    items = load_disabled_rules()
    remaining = [item for item in items if item.get("id") != disabled_id]
    if len(remaining) == len(items):
        return False
    save_disabled_rules(remaining)
    return True
