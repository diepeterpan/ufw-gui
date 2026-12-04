"""
UFW-WEB - Listening Ports & Container Mapping Router
"""

from fastapi import APIRouter, Depends

from backend.routers.ufw_router import get_rules
from backend.services.auth_service import get_current_user
from backend.services.port_scanner_service import (
    enrich_connections_with_rules,
    enrich_ports_with_rules,
    get_active_connections,
    get_listening_ports,
)

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api", tags=["Ports"])


@router.get("/ports")
async def list_listening_ports(user=current_user_dependency):
    """Return cached listening-port scan enriched with current UFW rule matches."""
    scan = await get_listening_ports(force_refresh=False)
    rules_data = await get_rules(user=user)
    return enrich_ports_with_rules(scan, rules_data.get("rules", []))


@router.post("/ports/refresh")
async def refresh_listening_ports(user=current_user_dependency):
    """Force a fresh listening-port scan, update the cache, and match UFW rules."""
    scan = await get_listening_ports(force_refresh=True)
    rules_data = await get_rules(user=user)
    return enrich_ports_with_rules(scan, rules_data.get("rules", []))


@router.get("/connections")
async def list_active_connections(counters: bool = False, user=current_user_dependency):
    """Return cached active connections (`ss -tupn(i)`) enriched with UFW rule matches."""
    scan = await get_active_connections(force_refresh=False, include_counters=counters)
    listening = await get_listening_ports(force_refresh=False)
    rules_data = await get_rules(user=user)
    return enrich_connections_with_rules(
        scan,
        rules_data.get("rules", []),
        listening_ports=listening.get("rows", []),
    )


@router.post("/connections/refresh")
async def refresh_active_connections(counters: bool = False, user=current_user_dependency):
    """Force a fresh active-connections scan (`ss -tupn(i)`) and match UFW rules."""
    scan = await get_active_connections(force_refresh=True, include_counters=counters)
    listening = await get_listening_ports(force_refresh=False)
    rules_data = await get_rules(user=user)
    return enrich_connections_with_rules(
        scan,
        rules_data.get("rules", []),
        listening_ports=listening.get("rows", []),
    )
