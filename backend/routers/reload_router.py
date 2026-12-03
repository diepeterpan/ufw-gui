"""Recovery-status endpoint; automatic test/rollback mode is removed."""

from fastapi import APIRouter, Depends

from backend.services.auth_service import get_current_user
from backend.services.recovery_guard import (
    MANUAL_RECOVERY_REQUIRED,
    has_unresolved_recovery_marker,
    recovery_state_lock,
)

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api/reload", tags=["Recovery"])

IMMEDIATE_APPLY_DETAIL = (
    "immediate_apply: automatic rollback is not enabled; firewall changes "
    "apply immediately and must be verified by the operator."
)


@router.get("/status")
async def get_recovery_status(user=current_user_dependency):
    async with recovery_state_lock():
        unresolved = has_unresolved_recovery_marker()
    return {
        "mode": "manual_recovery_required" if unresolved else "immediate_apply",
        "unresolved_marker": unresolved,
        "automatic_rollback": False,
        "firewall_mutations_blocked": unresolved,
        "detail": MANUAL_RECOVERY_REQUIRED if unresolved else IMMEDIATE_APPLY_DETAIL,
    }
