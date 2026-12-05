"""UFW-WEB - Curated Blocklists & Blocklist Rules Router."""

from typing import Optional
import shutil
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.services.auth_service import get_current_user
from backend.services.blocklists_service import (
    BLOCKLIST_PRESETS,
    _is_schedule_allowing_rule,
    _run_sys_cmd,
    get_blocklist_rule_hits,
    ipset_names_for_feed,
    load_blocklists_state,
    reconcile_blocklist_iptables,
    resolve_feed_url,
    save_blocklists_state,
    sync_feed,
    validate_feed_name,
)
from backend.services.database_service import log_action
from backend.services.recovery_guard import protect_firewall_mutation
from backend.services.schedules_service import load_schedules
from backend.utils.validators import is_valid_comment, is_valid_interface

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api", tags=["Blocklists"])


class BlocklistFeedSchema(BaseModel):
    name: str = Field(..., min_length=1, max_length=32)
    preset: str = Field(default="custom", max_length=32)
    url: str = Field(default="", max_length=400)
    country_code: str = Field(default="", max_length=4)
    refresh_hours: int = Field(default=24, ge=0, le=168)
    protect_lan: bool = True
    enabled: bool = True
    sync_now: bool = True


class BlocklistRuleSchema(BaseModel):
    feed_id: str = Field(..., min_length=1, max_length=32)
    direction: str = Field(default="in")
    action: str = Field(default="drop")
    interface: str = Field(default="", max_length=15)
    log_mode: str = Field(default="", max_length=16)
    schedule_id: Optional[str] = Field(default="", max_length=32)
    enabled: bool = True
    comment: str = Field(default="", max_length=255)


def _enrich_state(state: dict) -> dict:
    feeds_by_id = {f.get("id"): f for f in state.get("feeds", [])}
    schedules = load_schedules()
    sched_by_id = {s.get("id"): s for s in schedules}
    enriched_rules = []
    for r in state.get("rules", []):
        feed = feeds_by_id.get(r.get("feed_id")) or {}
        sched = sched_by_id.get(r.get("schedule_id")) if r.get("schedule_id") else None
        in_window = _is_schedule_allowing_rule(r, schedules)
        effective_active = bool(r.get("enabled", True)) and bool(feed.get("enabled", True)) and in_window
        enriched_rules.append(
            {
                **r,
                "feed_name": feed.get("name", "unknown"),
                "entry_count": feed.get("entry_count", 0),
                "schedule_name": sched.get("name", "") if sched else "",
                "schedule_enabled": bool(sched.get("enabled", True)) if sched else False,
                "in_window": in_window,
                "effective_active": effective_active,
            }
        )
    return {"feeds": state.get("feeds", []), "rules": enriched_rules}


@router.get("/blocklists/presets")
async def list_blocklist_presets(user=current_user_dependency):
    return {
        "presets": [
            {"id": pid, **meta}
            for pid, meta in BLOCKLIST_PRESETS.items()
        ]
    }


@router.get("/blocklists")
async def get_blocklists(user=current_user_dependency):
    return _enrich_state(load_blocklists_state())


@router.post("/blocklists/feeds")
@protect_firewall_mutation
async def create_blocklist_feed(data: BlocklistFeedSchema, user=current_user_dependency):
    try:
        clean_name = validate_feed_name(data.name)
        resolved_url = resolve_feed_url(data.preset, data.url, data.country_code)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    state = load_blocklists_state()
    if any(str(f.get("name") or "").lower() == clean_name.lower() for f in state["feeds"]):
        raise HTTPException(status_code=409, detail=f"Blocklist '{clean_name}' already exists.")

    record = {
        "id": uuid.uuid4().hex[:12],
        "name": clean_name,
        "preset": data.preset.strip().lower(),
        "url": resolved_url,
        "country_code": data.country_code.strip().lower(),
        "refresh_hours": int(data.refresh_hours),
        "protect_lan": bool(data.protect_lan),
        "enabled": bool(data.enabled),
        "v4_count": 0,
        "v6_count": 0,
        "entry_count": 0,
        "skipped_private": 0,
        "last_synced_at": "",
        "last_error": "",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    state["feeds"].append(record)
    save_blocklists_state(state)
    log_action(user["username"], "CREATE_BLOCKLIST", clean_name)

    if data.sync_now:
        try:
            record = await sync_feed(record["id"])
        except Exception as exc:
            st2 = load_blocklists_state()
            for f in st2["feeds"]:
                if f.get("id") == record["id"]:
                    f["last_error"] = f"Sync failed: {type(exc).__name__}"
            save_blocklists_state(st2)
    return {"feed": record}


@router.put("/blocklists/feeds/{feed_id}")
@protect_firewall_mutation
async def update_blocklist_feed(
    feed_id: str,
    data: BlocklistFeedSchema,
    user=current_user_dependency,
):
    try:
        clean_name = validate_feed_name(data.name)
        resolved_url = resolve_feed_url(data.preset, data.url, data.country_code)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    state = load_blocklists_state()
    target = next((f for f in state["feeds"] if f.get("id") == feed_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Blocklist feed not found.")
    if any(
        f.get("id") != feed_id and str(f.get("name") or "").lower() == clean_name.lower()
        for f in state["feeds"]
    ):
        raise HTTPException(status_code=409, detail=f"Blocklist '{clean_name}' already exists.")

    target["name"] = clean_name
    target["preset"] = data.preset.strip().lower()
    target["url"] = resolved_url
    target["country_code"] = data.country_code.strip().lower()
    target["refresh_hours"] = int(data.refresh_hours)
    target["protect_lan"] = bool(data.protect_lan)
    target["enabled"] = bool(data.enabled)
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    if data.sync_now:
        try:
            target = await sync_feed(feed_id)
        except Exception as exc:
            st2 = load_blocklists_state()
            for f in st2["feeds"]:
                if f.get("id") == feed_id:
                    f["last_error"] = f"Sync failed: {type(exc).__name__}"
            save_blocklists_state(st2)
    log_action(user["username"], "UPDATE_BLOCKLIST", clean_name)
    return {"feed": target}


@router.post("/blocklists/feeds/{feed_id}/sync")
@protect_firewall_mutation
async def sync_blocklist_feed_now(feed_id: str, user=current_user_dependency):
    try:
        updated = await sync_feed(feed_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to download/sync feed: {type(exc).__name__}")
    log_action(user["username"], "SYNC_BLOCKLIST", f"{updated.get('name')} ({updated.get('entry_count')} entries)")
    return {"feed": updated}


@router.delete("/blocklists/feeds/{feed_id}")
@protect_firewall_mutation
async def delete_blocklist_feed(feed_id: str, user=current_user_dependency):
    state = load_blocklists_state()
    target = next((f for f in state["feeds"] if f.get("id") == feed_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Blocklist feed not found.")
    state["feeds"] = [f for f in state["feeds"] if f.get("id") != feed_id]
    state["rules"] = [r for r in state["rules"] if r.get("feed_id") != feed_id]
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    ipset_bin = shutil.which("ipset")
    if ipset_bin:
        s4, s6 = ipset_names_for_feed(feed_id)
        await _run_sys_cmd([ipset_bin, "destroy", s4])
        await _run_sys_cmd([ipset_bin, "destroy", s6])
    log_action(user["username"], "DELETE_BLOCKLIST", str(target.get("name") or feed_id))
    return {"deleted": True, "id": feed_id}


def _validate_bl_rule_fields(data: BlocklistRuleSchema) -> tuple[str, str, str, str, str]:
    direction = data.direction.strip().lower()
    if direction not in {"in", "out", "route"}:
        raise HTTPException(status_code=400, detail="Direction must be in, out, or route.")
    action = data.action.strip().lower()
    if action not in {"drop", "reject", "deny"}:
        raise HTTPException(status_code=400, detail="Action must be drop/deny or reject.")
    norm_action = "reject" if action == "reject" else "drop"
    iface = data.interface.strip()
    if iface and not is_valid_interface(iface):
        raise HTTPException(status_code=400, detail="Invalid interface name.")
    log_mode = (data.log_mode or "").strip().lower()
    if log_mode == "none":
        log_mode = ""
    if log_mode not in {"", "log", "log-all"}:
        raise HTTPException(status_code=400, detail="Invalid log mode.")
    comment = data.comment.strip()
    if comment and not is_valid_comment(comment):
        raise HTTPException(status_code=400, detail="Invalid comment.")
    return direction, norm_action, iface, log_mode, comment


@router.post("/blocklists/rules")
@protect_firewall_mutation
async def create_blocklist_rule(data: BlocklistRuleSchema, user=current_user_dependency):
    state = load_blocklists_state()
    if not any(f.get("id") == data.feed_id for f in state["feeds"]):
        raise HTTPException(status_code=404, detail="Referenced blocklist feed not found.")
    direction, norm_action, iface, log_mode, comment = _validate_bl_rule_fields(data)
    record = {
        "id": uuid.uuid4().hex[:12],
        "feed_id": data.feed_id,
        "direction": direction,
        "action": norm_action,
        "interface": iface,
        "log_mode": log_mode,
        "schedule_id": (data.schedule_id or "").strip(),
        "enabled": bool(data.enabled),
        "comment": comment,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    state["rules"].append(record)
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    log_action(user["username"], "CREATE_BLOCKLIST_RULE", f"Feed: {data.feed_id}, Dir: {direction}")
    return {"rule": record}


@router.put("/blocklists/rules/{rule_id}")
@protect_firewall_mutation
async def update_blocklist_rule(rule_id: str, data: BlocklistRuleSchema, user=current_user_dependency):
    state = load_blocklists_state()
    target = next((r for r in state["rules"] if r.get("id") == rule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Blocklist rule not found.")
    if not any(f.get("id") == data.feed_id for f in state["feeds"]):
        raise HTTPException(status_code=404, detail="Referenced blocklist feed not found.")
    direction, norm_action, iface, log_mode, comment = _validate_bl_rule_fields(data)
    target["feed_id"] = data.feed_id
    target["direction"] = direction
    target["action"] = norm_action
    target["interface"] = iface
    target["log_mode"] = log_mode
    target["schedule_id"] = (data.schedule_id or "").strip()
    target["enabled"] = bool(data.enabled)
    target["comment"] = comment
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    log_action(user["username"], "UPDATE_BLOCKLIST_RULE", rule_id)
    return {"rule": target}


@router.post("/blocklists/rules/{rule_id}/toggle")
@protect_firewall_mutation
async def toggle_blocklist_rule(rule_id: str, user=current_user_dependency):
    state = load_blocklists_state()
    target = next((r for r in state["rules"] if r.get("id") == rule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Blocklist rule not found.")
    target["enabled"] = not bool(target.get("enabled", True))
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    log_action(user["username"], "TOGGLE_BLOCKLIST_RULE", f"{rule_id}={target['enabled']}")
    return {"rule": target}


@router.delete("/blocklists/rules/{rule_id}")
@protect_firewall_mutation
async def delete_blocklist_rule(rule_id: str, user=current_user_dependency):
    state = load_blocklists_state()
    remaining = [r for r in state["rules"] if r.get("id") != rule_id]
    if len(remaining) == len(state["rules"]):
        raise HTTPException(status_code=404, detail="Blocklist rule not found.")
    state["rules"] = remaining
    save_blocklists_state(state)
    await reconcile_blocklist_iptables()
    log_action(user["username"], "DELETE_BLOCKLIST_RULE", rule_id)
    return {"deleted": True, "id": rule_id}


@router.get("/blocklists/rules/hits")
async def get_blocklist_hits(user=current_user_dependency):
    return {"hits": await get_blocklist_rule_hits()}
