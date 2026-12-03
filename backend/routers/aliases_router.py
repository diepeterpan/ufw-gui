"""UFW-WEB - IP/CIDR Aliases router."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from backend.routers.ufw_router import (
    _build_ufw_rule_args,
    _rule_to_export_dict,
    _verify_expected_rules_hash,
    get_rules,
)
from backend.services.aliases_service import (
    delete_alias,
    extract_alias_slots,
    extract_alias_tags,
    get_alias,
    load_aliases,
    strip_alias_tag_keep_name,
    upsert_alias,
)
from backend.services.auth_service import get_current_user
from backend.services.database_service import log_action
from backend.services.recovery_guard import protect_firewall_mutation
from backend.services.subprocess_service import run_ufw

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api", tags=["Aliases"])


class AliasPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=32)
    description: str = Field(default="", max_length=255)
    entries: list[str] = Field(..., min_length=1, max_length=200)


class AliasUpdatePayload(BaseModel):
    description: str = Field(default="", max_length=255)
    entries: list[str] = Field(..., min_length=1, max_length=200)


@router.get("/aliases")
async def list_aliases(user=current_user_dependency):
    aliases = load_aliases()
    rules_data = await get_rules(user=user)
    rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []

    counts: dict[str, int] = {}
    for rule in rules:
        for tag in extract_alias_tags(str(rule.get("comment") or "")):
            counts[tag] = counts.get(tag, 0) + 1

    return {
        "aliases": [
            {**alias, "rule_count": counts.get(str(alias.get("name") or ""), 0)}
            for alias in aliases
        ]
    }


@router.post("/aliases")
async def create_alias(payload: AliasPayload, user=current_user_dependency):
    record = upsert_alias(
        name=payload.name,
        entries=payload.entries,
        description=payload.description,
        create_only=True,
    )
    log_action(
        user["username"],
        "ADD_ALIAS",
        f"Name: {record['name']}, Entries: {len(record['entries'])}",
    )
    return {"alias": record}


@router.put("/aliases/{name}")
async def update_alias(
    name: str,
    payload: AliasUpdatePayload,
    user=current_user_dependency,
):
    record = upsert_alias(
        name=name,
        entries=payload.entries,
        description=payload.description,
        update_only=True,
    )
    log_action(
        user["username"],
        "EDIT_ALIAS",
        f"Name: {record['name']}, Entries: {len(record['entries'])}",
    )
    return {"alias": record}


@router.delete("/aliases/{name}")
@protect_firewall_mutation
async def remove_alias(
    name: str,
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    if get_alias(name) is None:
        raise HTTPException(status_code=404, detail=f"Alias '{name}' not found.")

    rules_data = await get_rules(user=user)
    rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []
    matching_rules = [
        r for r in rules if name in extract_alias_tags(str(r.get("comment") or ""))
    ]

    if matching_rules:
        await _verify_expected_rules_hash(if_match, user)
        for r in matching_rules:
            rid = str(r.get("id") or "")
            if not rid.isdigit():
                continue
            exp = _rule_to_export_dict(r)
            new_comment = strip_alias_tag_keep_name(exp["comment"], name)
            args = _build_ufw_rule_args(
                exp["action"],
                exp["port"],
                exp["proto"],
                exp["ip"],
                new_comment,
                exp["app"],
                exp["direction"],
                exp["log_mode"],
                exp["src_ip"],
                exp["src_port"],
                exp["dst_ip"],
                exp["interface"],
                exp["in_interface"],
                exp["out_interface"],
            )
            await run_ufw("--force", "delete", rid)
            try:
                await run_ufw("insert", rid, *args)
            except HTTPException:
                await run_ufw(*args)

    delete_alias(name)
    log_action(
        user["username"],
        "DELETE_ALIAS",
        f"Name: {name}, UpdatedRules: {len(matching_rules)}",
    )
    return {"deleted": True, "name": name, "updated_rules": len(matching_rules)}


@router.post("/aliases/{name}/sync")
@protect_firewall_mutation
async def sync_alias_rules(
    name: str,
    if_match: str | None = Header(default=None, alias="If-Match"),
    user=current_user_dependency,
):
    alias = get_alias(name)
    if alias is None:
        raise HTTPException(status_code=404, detail=f"Alias '{name}' not found.")

    await _verify_expected_rules_hash(if_match, user)
    rules_data = await get_rules(user=user)
    rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []

    matching_rules = [
        r for r in rules if name in extract_alias_tags(str(r.get("comment") or ""))
    ]
    if not matching_rules:
        return {"alias": name, "removed": 0, "added": 0}

    # Group matching rules by their non-IP rule template so each rule group
    # expands cleanly to the updated alias entries.
    templates: dict[tuple, dict] = {}
    rule_ids_desc: list[int] = []
    for r in matching_rules:
        rid = str(r.get("id") or "")
        if rid.isdigit():
            rule_ids_desc.append(int(rid))
        exp = _rule_to_export_dict(r)
        src_tags, dst_tags, _legacy = extract_alias_slots(exp["comment"])
        in_src = name in src_tags
        in_dst = name in dst_tags
        if in_src and in_dst:
            slot = "both"
        elif in_dst:
            slot = "dst"
        elif in_src:
            slot = "src"
        else:
            is_dst_only = exp["direction"] == "out" and not exp["src_ip"] and bool(exp["dst_ip"])
            slot = "dst" if is_dst_only else "src"

        fixed_src = "" if slot in {"src", "both"} else exp["src_ip"]
        fixed_dst = "" if slot in {"dst", "both"} else exp["dst_ip"]
        tpl_key = (
            exp["action"],
            exp["port"],
            exp["proto"],
            exp["src_port"],
            exp["in_interface"],
            exp["out_interface"],
            exp["comment"],
            exp["app"],
            exp["direction"],
            exp["log_mode"],
            slot,
            fixed_src,
            fixed_dst,
        )
        if tpl_key not in templates:
            templates[tpl_key] = exp

    new_args_list: list[list[str]] = []
    for tpl_key, exp in templates.items():
        slot = tpl_key[10]
        for entry in alias["entries"]:
            src_ip = entry if slot in {"src", "both"} else exp["src_ip"]
            dst_ip = entry if slot in {"dst", "both"} else exp["dst_ip"]
            new_args_list.append(
                _build_ufw_rule_args(
                    exp["action"],
                    exp["port"],
                    exp["proto"],
                    dst_ip if exp["direction"] == "out" else src_ip,
                    exp["comment"],
                    exp["app"],
                    exp["direction"],
                    exp["log_mode"],
                    src_ip,
                    exp["src_port"],
                    dst_ip,
                    exp["interface"],
                    exp["in_interface"],
                    exp["out_interface"],
                )
            )

    rule_ids_desc.sort(reverse=True)
    for rid in rule_ids_desc:
        await run_ufw("--force", "delete", str(rid))
    for args in new_args_list:
        await run_ufw(*args)

    log_action(
        user["username"],
        "SYNC_ALIAS",
        f"Name: {name}, Removed: {len(rule_ids_desc)}, Added: {len(new_args_list)}",
    )
    return {
        "alias": name,
        "removed": len(rule_ids_desc),
        "added": len(new_args_list),
    }
