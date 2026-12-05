"""
UFW-WEB - Listening Ports & Container Mapping Router
"""

from fastapi import APIRouter, Depends

from backend.routers.ufw_router import _rule_to_export_dict, get_rules
from backend.services.auth_service import get_current_user
from backend.services.network_service import get_network_topology
from backend.services.port_scanner_service import (
    enrich_connections_with_rules,
    enrich_ports_with_rules,
    get_active_connections,
    get_listening_ports,
)
from backend.services.schedules_service import (
    _norm_rule,
    evaluate_schedule_window,
    load_schedules,
)

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api", tags=["Ports"])


def _attach_schedule_metadata(payload: dict) -> dict:
    schedules = load_schedules()
    if not schedules:
        return payload
    by_rule = []
    for s in schedules:
        w_state, expired = evaluate_schedule_window(s)
        info = {
            "id": s.get("id", ""),
            "name": s.get("name", ""),
            "enabled": bool(s.get("enabled", True)),
            "days": s.get("days", []),
            "start_time": s.get("start_time", ""),
            "end_time": s.get("end_time", ""),
            "expires_at": s.get("expires_at", ""),
            "window_state": "expired" if expired else w_state,
        }
        for b in s.get("rules") or []:
            if isinstance(b, dict) and isinstance(b.get("rule"), dict):
                by_rule.append((_norm_rule(b["rule"]), info))
    if not by_rule:
        return payload
    for row in payload.get("rows", []):
        for m in row.get("matched_rules", []) or []:
            norm_m = _norm_rule(_rule_to_export_dict(m))
            sched = next((info for norm_s, info in by_rule if norm_s == norm_m), None)
            if sched is not None:
                m["schedule"] = sched
    return payload


@router.get("/ports")
async def list_listening_ports(user=current_user_dependency):
    """Return cached listening-port scan enriched with current UFW rule matches."""
    scan = await get_listening_ports(force_refresh=False)
    rules_data = await get_rules(user=user)
    return _attach_schedule_metadata(enrich_ports_with_rules(scan, rules_data.get("rules", [])))


@router.post("/ports/refresh")
async def refresh_listening_ports(user=current_user_dependency):
    """Force a fresh listening-port scan, update the cache, and match UFW rules."""
    scan = await get_listening_ports(force_refresh=True)
    rules_data = await get_rules(user=user)
    return _attach_schedule_metadata(enrich_ports_with_rules(scan, rules_data.get("rules", [])))


@router.get("/connections")
async def list_active_connections(counters: bool = False, user=current_user_dependency):
    """Return cached active connections (`ss -tupn(i)`) enriched with UFW rule matches."""
    scan = await get_active_connections(force_refresh=False, include_counters=counters)
    listening = await get_listening_ports(force_refresh=False)
    rules_data = await get_rules(user=user)
    return _attach_schedule_metadata(
        enrich_connections_with_rules(
            scan,
            rules_data.get("rules", []),
            listening_ports=listening.get("rows", []),
        )
    )


@router.get("/network")
async def get_network_view(_user=current_user_dependency):
    """Return cached host interfaces, Docker networks, and UFW topology correlation."""
    return await get_network_topology(force_refresh=False)


@router.post("/network/refresh")
async def refresh_network_view(_user=current_user_dependency):
    """Force a fresh host & Docker network topology scan."""
    return await get_network_topology(force_refresh=True)


@router.post("/connections/refresh")
async def refresh_active_connections(counters: bool = False, user=current_user_dependency):
    """Force a fresh active-connections scan (`ss -tupn(i)`) and match UFW rules."""
    scan = await get_active_connections(force_refresh=True, include_counters=counters)
    listening = await get_listening_ports(force_refresh=False)
    rules_data = await get_rules(user=user)
    return _attach_schedule_metadata(
        enrich_connections_with_rules(
            scan,
            rules_data.get("rules", []),
            listening_ports=listening.get("rows", []),
        )
    )


@router.get("/network")
async def get_network_view(_user=current_user_dependency):
    """Return cached host interfaces, Docker networks, and UFW topology correlation."""
    return await get_network_topology(force_refresh=False)


@router.post("/network/refresh")
async def refresh_network_view(_user=current_user_dependency):
    """Force a fresh host & Docker network topology scan."""
    return await get_network_topology(force_refresh=True)
