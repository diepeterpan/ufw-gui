"""IP/CIDR Alias persistence and validation under /app/data/aliases.json."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from backend.services import filesystem_service
from backend.utils.validators import is_valid_comment, is_valid_ip

ALIAS_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
ALIAS_TAG_RE = re.compile(r"\[(?:(?:src|dst)-)?alias:([A-Za-z0-9_-]{1,32})\]")
SRC_ALIAS_TAG_RE = re.compile(r"\[src-alias:([A-Za-z0-9_-]{1,32})\]")
DST_ALIAS_TAG_RE = re.compile(r"\[dst-alias:([A-Za-z0-9_-]{1,32})\]")


def _aliases_file_path() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "aliases.json")


def validate_alias_name(name: str) -> str:
    clean = str(name or "").strip()
    if not ALIAS_NAME_RE.fullmatch(clean):
        raise HTTPException(
            status_code=400,
            detail="Alias name must be 1-32 characters using letters, numbers, '-' or '_'.",
        )
    return clean


def validate_alias_entries(entries: list[str]) -> list[str]:
    if not isinstance(entries, list) or len(entries) == 0:
        raise HTTPException(
            status_code=400,
            detail="Alias must contain at least one IP address or CIDR.",
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in entries:
        item = str(raw or "").strip()
        if not item:
            continue
        if not is_valid_ip(item):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid IP or CIDR in alias: {item}",
            )
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    if not cleaned:
        raise HTTPException(
            status_code=400,
            detail="Alias must contain at least one valid IP address or CIDR.",
        )
    if len(cleaned) > 200:
        raise HTTPException(
            status_code=400,
            detail="Alias cannot exceed 200 IP/CIDR entries.",
        )
    return cleaned


def load_aliases() -> list[dict[str, Any]]:
    path = _aliases_file_path()
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("aliases"), list):
            return [a for a in data["aliases"] if isinstance(a, dict) and a.get("name")]
    except (OSError, ValueError):
        return []
    return []


def _save_aliases(aliases: list[dict[str, Any]]) -> None:
    data_dir = filesystem_service.DATA_DIR
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(dir=data_dir, prefix="aliases_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"aliases": aliases}, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, _aliases_file_path())
    except BaseException:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def get_alias(name: str) -> dict[str, Any] | None:
    clean = str(name or "").strip()
    for alias in load_aliases():
        if alias.get("name") == clean:
            return alias
    return None


def upsert_alias(
    *,
    name: str,
    entries: list[str],
    description: str = "",
    create_only: bool = False,
    update_only: bool = False,
) -> dict[str, Any]:
    clean_name = validate_alias_name(name)
    clean_entries = validate_alias_entries(entries)
    clean_desc = str(description or "").strip()
    if clean_desc and not is_valid_comment(clean_desc):
        raise HTTPException(status_code=400, detail="Invalid alias description.")

    aliases = load_aliases()
    existing_idx = next((i for i, a in enumerate(aliases) if a.get("name") == clean_name), None)

    if create_only and existing_idx is not None:
        raise HTTPException(status_code=409, detail=f"Alias '{clean_name}' already exists.")
    if update_only and existing_idx is None:
        raise HTTPException(status_code=404, detail=f"Alias '{clean_name}' not found.")

    record = {
        "name": clean_name,
        "description": clean_desc,
        "entries": clean_entries,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    if existing_idx is not None:
        aliases[existing_idx] = record
    else:
        aliases.append(record)
    aliases.sort(key=lambda a: str(a.get("name") or "").lower())
    _save_aliases(aliases)
    return record


def delete_alias(name: str) -> bool:
    clean_name = validate_alias_name(name)
    aliases = load_aliases()
    remaining = [a for a in aliases if a.get("name") != clean_name]
    if len(remaining) == len(aliases):
        return False
    _save_aliases(remaining)
    return True


def extract_alias_tags(comment: str) -> list[str]:
    return ALIAS_TAG_RE.findall(str(comment or ""))


def extract_alias_slots(comment: str) -> tuple[list[str], list[str], list[str]]:
    """Return (src_aliases, dst_aliases, legacy_unscoped_aliases) from a comment."""
    text = str(comment or "")
    src = SRC_ALIAS_TAG_RE.findall(text)
    dst = DST_ALIAS_TAG_RE.findall(text)
    legacy = re.findall(r"\[alias:([A-Za-z0-9_-]{1,32})\]", text)
    return src, dst, legacy


def attach_alias_tag(comment: str, alias_name: str) -> str:
    tag = f"[alias:{alias_name}]"
    clean = str(comment or "").strip()
    if tag in clean:
        return clean
    combined = f"{tag} {clean}".strip() if clean else tag
    if len(combined) > 255:
        combined = combined[:255].rstrip()
    return combined


def attach_alias_tags(comment: str, src_alias: str = "", dst_alias: str = "") -> str:
    clean = re.sub(
        r"\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]\s*",
        "",
        str(comment or ""),
    ).strip()
    tags: list[str] = []
    if src_alias:
        tags.append(f"[src-alias:{src_alias}]")
    if dst_alias:
        tags.append(f"[dst-alias:{dst_alias}]")
    if not tags:
        return clean
    combined = f"{' '.join(tags)} {clean}".strip() if clean else " ".join(tags)
    return combined[:255].rstrip()


def strip_alias_tag_keep_name(comment: str, alias_name: str) -> str:
    """Replace [src-alias:name]/[dst-alias:name]/[alias:name] with plain `name`."""
    pattern = re.compile(rf"\[(?:(?:src|dst)-)?alias:{re.escape(alias_name)}\]")
    updated = pattern.sub(alias_name, str(comment or "")).strip()
    return updated[:255].rstrip()
