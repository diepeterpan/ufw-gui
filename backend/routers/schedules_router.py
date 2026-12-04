"""UFW-WEB - Reusable Time-based Rule Schedules Router."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.routers.ufw_router import _rule_dict_to_args
from backend.services.auth_service import get_current_user
from backend.services.database_service import log_action
from backend.services.inactive_rules_service import get_inactive_rule, remove_inactive_rule
from backend.services.schedules_service import (
    _norm_rule,
    evaluate_schedule_window,
    load_schedules,
    reconcile_schedules_once,
    save_schedules,
    validate_schedule_fields,
)
from backend.services.subprocess_service import run_ufw

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api", tags=["Schedules"])


class RuleScheduleSchema(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    enabled: bool = True
    days: list[int] = Field(..., min_length=1, max_length=7)
    start_time: str = Field(..., pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    end_time: str = Field(..., pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    expires_at: str | None = Field(default=None, max_length=64)
    rule: dict | None = None
    rules: list[dict] | None = None


def _enrich_schedule(item: dict) -> dict:
    window_state, expired = evaluate_schedule_window(item)
    return {
        **item,
        "window_state": "expired" if expired else window_state,
    }


def _detach_rule_from_other_schedules(items: list[dict], norm_target: dict[str, str], keep_id: str | None = None) -> None:
    for s in items:
        if keep_id and s.get("id") == keep_id:
            continue
        s["rules"] = [
            b for b in (s.get("rules") or []) if _norm_rule(b.get("rule") or {}) != norm_target
        ]


@router.get("/schedules")
async def list_schedules(user=current_user_dependency):
    return {"schedules": [_enrich_schedule(s) for s in load_schedules()]}


@router.post("/schedules")
async def create_schedule(data: RuleScheduleSchema, user=current_user_dependency):
    try:
        clean_name, clean_days, clean_start, clean_end, clean_exp = validate_schedule_fields(
            data.name, data.days, data.start_time, data.end_time, data.expires_at
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    items = load_schedules()
    if any(str(s.get("name") or "").strip().lower() == clean_name.lower() for s in items):
        raise HTTPException(status_code=409, detail=f"Schedule '{clean_name}' already exists.")

    bindings: list[dict] = []
    if isinstance(data.rules, list):
        for entry in data.rules:
            r_dict = entry.get("rule") if isinstance(entry, dict) and isinstance(entry.get("rule"), dict) else entry
            if not isinstance(r_dict, dict):
                raise HTTPException(status_code=400, detail="Invalid rule in schedule.")
            _rule_dict_to_args(r_dict)
            _detach_rule_from_other_schedules(items, _norm_rule(r_dict))
            bindings.append({"rule": r_dict, "inactive_rule_id": None})
    elif isinstance(data.rule, dict):
        _rule_dict_to_args(data.rule)
        _detach_rule_from_other_schedules(items, _norm_rule(data.rule))
        bindings.append({"rule": data.rule, "inactive_rule_id": None})

    record = {
        "id": uuid.uuid4().hex[:12],
        "name": clean_name,
        "enabled": bool(data.enabled),
        "days": clean_days,
        "start_time": clean_start,
        "end_time": clean_end,
        "expires_at": clean_exp,
        "rules": bindings,
        "last_state": None,
        "last_transition_at": "",
        "created_by": user["username"],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    items.append(record)
    save_schedules(items)
    log_action(user["username"], "CREATE_SCHEDULE", f"{clean_name} ({clean_start}-{clean_end})")
    await reconcile_schedules_once()
    refreshed = next((s for s in load_schedules() if s.get("id") == record["id"]), record)
    return {"schedule": _enrich_schedule(refreshed)}


@router.put("/schedules/{schedule_id}")
async def update_schedule(
    schedule_id: str,
    data: RuleScheduleSchema,
    user=current_user_dependency,
):
    try:
        clean_name, clean_days, clean_start, clean_end, clean_exp = validate_schedule_fields(
            data.name, data.days, data.start_time, data.end_time, data.expires_at
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    items = load_schedules()
    target = next((s for s in items if s.get("id") == schedule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    if any(
        s.get("id") != schedule_id and str(s.get("name") or "").strip().lower() == clean_name.lower()
        for s in items
    ):
        raise HTTPException(status_code=409, detail=f"Schedule '{clean_name}' already exists.")

    target["name"] = clean_name
    target["enabled"] = bool(data.enabled)
    target["days"] = clean_days
    target["start_time"] = clean_start
    target["end_time"] = clean_end
    target["expires_at"] = clean_exp
    if isinstance(data.rule, dict):
        _rule_dict_to_args(data.rule)
        norm_r = _norm_rule(data.rule)
        _detach_rule_from_other_schedules(items, norm_r, keep_id=schedule_id)
        if not any(_norm_rule(b.get("rule") or {}) == norm_r for b in (target.get("rules") or [])):
            target.setdefault("rules", []).append({"rule": data.rule, "inactive_rule_id": None})

    save_schedules(items)
    log_action(user["username"], "UPDATE_SCHEDULE", f"{clean_name} ({clean_start}-{clean_end})")
    await reconcile_schedules_once()
    refreshed = next((s for s in load_schedules() if s.get("id") == schedule_id), target)
    return {"schedule": _enrich_schedule(refreshed)}


@router.post("/schedules/{schedule_id}/attach")
async def attach_rule_to_schedule(
    schedule_id: str,
    rule: dict = Body(..., embed=True),
    user=current_user_dependency,
):
    _rule_dict_to_args(rule)
    items = load_schedules()
    target = next((s for s in items if s.get("id") == schedule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")

    norm_r = _norm_rule(rule)
    _detach_rule_from_other_schedules(items, norm_r, keep_id=schedule_id)
    if not any(_norm_rule(b.get("rule") or {}) == norm_r for b in (target.get("rules") or [])):
        target.setdefault("rules", []).append({"rule": rule, "inactive_rule_id": None})
    save_schedules(items)
    log_action(user["username"], "ATTACH_SCHEDULE", f"{target.get('name')}")
    await reconcile_schedules_once()
    refreshed = next((s for s in load_schedules() if s.get("id") == schedule_id), target)
    return {"schedule": _enrich_schedule(refreshed)}


@router.post("/schedules/{schedule_id}/toggle")
async def toggle_schedule(schedule_id: str, user=current_user_dependency):
    items = load_schedules()
    target = next((s for s in items if s.get("id") == schedule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    target["enabled"] = not bool(target.get("enabled", True))
    save_schedules(items)
    log_action(user["username"], "TOGGLE_SCHEDULE", f"{target.get('name')}={target['enabled']}")
    await reconcile_schedules_once()
    refreshed = next((s for s in load_schedules() if s.get("id") == schedule_id), target)
    return {"schedule": _enrich_schedule(refreshed)}


@router.delete("/schedules/{schedule_id}")
async def delete_schedule(
    schedule_id: str,
    reactivate_inactive: bool = False,
    user=current_user_dependency,
):
    items = load_schedules()
    target = next((s for s in items if s.get("id") == schedule_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    reactivated = 0
    if reactivate_inactive:
        for b in target.get("rules") or []:
            inact_id = b.get("inactive_rule_id") if isinstance(b, dict) else None
            if not inact_id:
                continue
            inact_item = get_inactive_rule(str(inact_id))
            rule_dict = (inact_item or {}).get("rule") or b.get("rule")
            if isinstance(rule_dict, dict):
                await run_ufw(*_rule_dict_to_args(rule_dict))
                remove_inactive_rule(str(inact_id))
                reactivated += 1
    remaining = [s for s in items if s.get("id") != schedule_id]
    save_schedules(remaining)
    log_action(user["username"], "DELETE_SCHEDULE", f"{schedule_id} (reactivated={reactivated})")
    return {"deleted": True, "id": schedule_id, "reactivated": reactivated}
