"""
UFW-WEB - Admin, settings, and snapshots router
"""

import logging
import re
import sqlite3

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.services.auth_service import get_current_user, hash_password
from backend.services.database_service import get_audit_logs, log_action
from backend.services.metrics_service import (
    get_metrics_snapshot,
    is_metrics_enabled,
    reset_metrics,
)
from backend.services.notification_service import (
    delete_channel,
    load_channels,
    mask_channel,
    test_single_channel,
    upsert_channel,
)
from backend.services.filesystem_service import (
    SNAPSHOT_RESTORE_UNAVAILABLE,
    bump_token_version,
    create_regular_user,
    delete_user_record,
    list_snapshots,
    load_config,
    load_users,
    save_config,
    update_user_record,
)
from backend.services.recovery_guard import (
    protect_firewall_mutation,
)
from backend.utils.validators import is_valid_new_password, is_valid_username

current_user_dependency = Depends(get_current_user)

router = APIRouter(prefix="/api", tags=["Admin"])

_TELEGRAM_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:-]+$")
logger = logging.getLogger(__name__)


class SettingsSchema(BaseModel):
    tg_enabled: bool = False
    tg_token: str | None = Field(default=None, max_length=100)
    tg_chat_id: str | None = Field(default=None, max_length=50)
    notify_audit: bool = True
    notify_intrusion: bool = False
    intrusion_threshold_pct: int = Field(default=25, ge=1, le=10000)

    model_config = {
        "extra": "ignore",
    }


# === Audit Logs ===


@router.get("/audit-logs")
async def get_audit(user=current_user_dependency):
    try:
        logs = get_audit_logs()
        return {"logs": logs}
    except sqlite3.Error as exc:
        logger.warning("Could not load audit logs (%s).", type(exc).__name__)
        return {"logs": []}


# === Users ===


@router.get("/users")
async def get_users(user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    users = load_users()
    return [
        {
            "username": name,
            "role": data.get("role"),
            "auth_type": data.get("auth_type", "local"),
        }
        for name, data in users.items()
    ]


@router.post("/users")
async def add_user(
    username: str = Body(..., max_length=64),
    password: str = Body("", max_length=72),
    role: str = Body("admin", max_length=32),
    auth_type: str = Body("local", max_length=16),
    user=current_user_dependency,
):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    clean_role = role.strip().lower() if isinstance(role, str) else "admin"
    clean_auth = auth_type.strip().lower() if isinstance(auth_type, str) else "local"
    if len(username) > 64 or not is_valid_username(username):
        raise HTTPException(status_code=400, detail="Invalid username")
    if clean_role not in ("admin", "superadmin"):
        raise HTTPException(status_code=400, detail="Role must be 'admin' or 'superadmin'")
    if clean_auth not in ("local", "oidc"):
        raise HTTPException(status_code=400, detail="Auth type must be 'local' or 'oidc'")
    if clean_auth == "local" and not is_valid_new_password(password):
        raise HTTPException(status_code=400, detail="Invalid password length")

    pwd_hash = hash_password(password) if clean_auth == "local" else "!oidc-managed!"

    try:
        # Preserve legacy-user migration, but never use a stale snapshot for writes.
        load_users()
        result = create_regular_user(
            user["username"], username, pwd_hash, role=clean_role, auth_type=clean_auth
        )
    except sqlite3.Error as exc:
        logger.warning("Failed to add user (%s).", type(exc).__name__)
        raise HTTPException(status_code=503, detail="User database is unavailable") from None
    if result == "forbidden":
        raise HTTPException(status_code=403)
    if result == "exists":
        raise HTTPException(status_code=409, detail="User already exists")
    log_action(user["username"], "ADD_USER", f"{username} ({clean_role}, {clean_auth})")
    return {"status": "success"}


@router.put("/users/{username}")
async def update_user(
    username: str,
    role: str | None = Body(None, max_length=32),
    password: str | None = Body(None, max_length=72),
    auth_type: str | None = Body(None, max_length=16),
    user=current_user_dependency,
):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    if len(username) > 64 or not is_valid_username(username):
        raise HTTPException(status_code=400, detail="Invalid username")

    clean_role: str | None = None
    if role is not None:
        clean_role = role.strip().lower() if isinstance(role, str) else "admin"
        if clean_role not in ("admin", "superadmin"):
            raise HTTPException(status_code=400, detail="Role must be 'admin' or 'superadmin'")

    clean_auth: str | None = None
    if auth_type is not None:
        clean_auth = auth_type.strip().lower() if isinstance(auth_type, str) else "local"
        if clean_auth not in ("local", "oidc"):
            raise HTTPException(status_code=400, detail="Auth type must be 'local' or 'oidc'")

    pwd_hash: str | None = None
    if password is not None and password != "":
        if not is_valid_new_password(password):
            raise HTTPException(status_code=400, detail="Invalid password length")
        pwd_hash = hash_password(password)

    if clean_role is None and pwd_hash is None and clean_auth is None:
        raise HTTPException(status_code=400, detail="Specify a role, auth type, or a new password")

    try:
        load_users()
        result = update_user_record(
            user["username"], username, role=clean_role, password_hash=pwd_hash, auth_type=clean_auth
        )
    except sqlite3.Error as exc:
        logger.warning("Failed to update user (%s).", type(exc).__name__)
        raise HTTPException(status_code=503, detail="User database is unavailable") from None

    if result == "forbidden":
        raise HTTPException(status_code=403)
    if result == "not_found":
        raise HTTPException(status_code=404, detail="User not found")
    if result == "last_superadmin":
        raise HTTPException(
            status_code=400,
            detail="Cannot remove the last superadmin. At least one superadmin is required.",
        )

    bump_token_version(username)
    changes = []
    if clean_role is not None:
        changes.append(f"role={clean_role}")
    if pwd_hash is not None:
        changes.append("password updated")
    log_action(user["username"], "EDIT_USER", f"{username} ({', '.join(changes)})")
    return {"status": "success"}


@router.delete("/users/{username}")
async def del_user(username: str, user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)

    if user["username"] == username:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")

    try:
        # Preserve legacy-user migration; the transaction rechecks all authorization.
        load_users()
        result = delete_user_record(user["username"], username)
    except sqlite3.Error as exc:
        logger.warning("Failed to delete user (%s).", type(exc).__name__)
        raise HTTPException(status_code=503, detail="User database is unavailable") from None
    if result == "forbidden":
        raise HTTPException(status_code=403)
    if result == "not_found":
        raise HTTPException(status_code=404, detail="User not found")
    if result == "self":
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    if result in ("superadmin", "last_superadmin"):
        raise HTTPException(status_code=400, detail="Cannot delete a superadmin")
    bump_token_version(username)
    log_action(user["username"], "DEL_USER", username)
    return {"status": "success"}


# === Settings ===


@router.get("/settings")
async def get_settings(user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    config = load_config()
    return {
        "tg_enabled": bool(config.get("tg_enabled", False)),
        "tg_token_configured": bool(config.get("tg_token")),
        "tg_chat_id": config.get("tg_chat_id", ""),
        "notify_audit": bool(config.get("notify_audit", True)),
        "notify_intrusion": bool(config.get("notify_intrusion", False)),
        "intrusion_threshold_pct": int(config.get("intrusion_threshold_pct", 25)),
    }


@router.post("/settings")
async def save_settings(
    data: SettingsSchema,
    user=current_user_dependency,
):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    settings = load_config()
    effective_token = (data.tg_token or settings.get("tg_token", "")).strip()
    if effective_token and not _TELEGRAM_TOKEN_RE.fullmatch(effective_token):
        raise HTTPException(
            status_code=400,
            detail="Invalid Telegram Bot Token format.",
        )
    effective_chat_id = (
        data.tg_chat_id if "tg_chat_id" in data.model_fields_set else settings.get("tg_chat_id", "")
    )
    if data.tg_enabled and (not effective_token or not (effective_chat_id or "").strip()):
        raise HTTPException(
            status_code=400,
            detail="Please enter both a Bot Token and Chat ID before enabling Telegram.",
        )
    try:
        settings["tg_enabled"] = bool(data.tg_enabled)
        settings["notify_audit"] = bool(data.notify_audit)
        settings["notify_intrusion"] = bool(data.notify_intrusion)
        settings["intrusion_threshold_pct"] = int(data.intrusion_threshold_pct)
        if data.tg_token:
            settings["tg_token"] = data.tg_token
        if "tg_chat_id" in data.model_fields_set:
            settings["tg_chat_id"] = data.tg_chat_id
        save_config(settings)
        return {"status": "success"}
    except OSError as exc:
        logger.error("Could not save settings (%s).", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to save settings")


@router.post("/settings/test-telegram")
async def test_telegram(
    data: SettingsSchema,
    user=current_user_dependency,
):
    import requests

    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    settings = load_config()
    token = (data.tg_token or settings.get("tg_token") or "").strip()
    chat_id = (data.tg_chat_id or settings.get("tg_chat_id") or "").strip()
    if not token or not chat_id:
        raise HTTPException(
            status_code=400,
            detail="Please enter both a Bot Token and Chat ID to test Telegram.",
        )
    if not _TELEGRAM_TOKEN_RE.fullmatch(token):
        raise HTTPException(
            status_code=400,
            detail="Invalid Telegram Bot Token format.",
        )
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={
                "chat_id": chat_id,
                "text": "🛡️ *UFW Management*\nTest Telegram notification.",
                "parse_mode": "Markdown",
            },
            timeout=5,
        )
        if not resp.ok:
            raise HTTPException(
                status_code=400,
                detail="Telegram rejected the request. Please verify your Bot Token and Chat ID.",
            )
        return {"status": "success", "message": "Test Telegram message sent."}
    except requests.RequestException:
        raise HTTPException(
            status_code=502,
            detail="Could not reach Telegram API. Check your network connection.",
        )


@router.get("/admin/metrics")
async def get_api_metrics(user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    if not is_metrics_enabled():
        raise HTTPException(status_code=404, detail="Metrics are disabled.")
    return get_metrics_snapshot()


@router.post("/admin/metrics/reset")
async def reset_api_metrics(user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    if not is_metrics_enabled():
        raise HTTPException(status_code=404, detail="Metrics are disabled.")
    reset_metrics()
    return {"status": "reset"}


class NotificationChannelSchema(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    type: str = Field(..., min_length=1, max_length=32)
    enabled: bool = True
    config: dict = Field(default_factory=dict)
    events: dict = Field(default_factory=lambda: {"audit": True, "intrusion": True})


@router.get("/notifications/channels")
async def list_notification_channels(user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    return {"channels": [mask_channel(ch) for ch in load_channels()]}


@router.post("/notifications/channels")
async def create_notification_channel(
    data: NotificationChannelSchema,
    user=current_user_dependency,
):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    try:
        saved = upsert_channel(
            channel_id=None,
            name=data.name,
            channel_type=data.type,
            enabled=data.enabled,
            config=data.config,
            events=data.events,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    log_action(user["username"], "CREATE_NOTIFY_CHANNEL", f"{saved['type']}:{saved['name']}")
    return {"channel": mask_channel(saved)}


@router.put("/notifications/channels/{channel_id}")
async def update_notification_channel(
    channel_id: str,
    data: NotificationChannelSchema,
    user=current_user_dependency,
):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    if not any(c.get("id") == channel_id for c in load_channels()):
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    try:
        saved = upsert_channel(
            channel_id=channel_id,
            name=data.name,
            channel_type=data.type,
            enabled=data.enabled,
            config=data.config,
            events=data.events,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    log_action(user["username"], "UPDATE_NOTIFY_CHANNEL", f"{saved['type']}:{saved['name']}")
    return {"channel": mask_channel(saved)}


@router.delete("/notifications/channels/{channel_id}")
async def remove_notification_channel(channel_id: str, user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    if not delete_channel(channel_id):
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    log_action(user["username"], "DELETE_NOTIFY_CHANNEL", channel_id)
    return {"deleted": True, "id": channel_id}


@router.post("/notifications/channels/{channel_id}/test")
async def test_saved_notification_channel(channel_id: str, user=current_user_dependency):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    target = next((c for c in load_channels() if c.get("id") == channel_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    try:
        test_single_channel(
            target.get("type", ""),
            target.get("config") or {},
            name=target.get("name", "Channel"),
        )
        return {"status": "success", "message": f"Test alert sent to {target.get('name')}."}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@router.post("/notifications/test-draft")
async def test_draft_notification_channel(
    data: NotificationChannelSchema,
    user=current_user_dependency,
):
    if user["role"] != "superadmin":
        raise HTTPException(status_code=403)
    try:
        test_single_channel(data.type, data.config, name=data.name)
        return {"status": "success", "message": f"Test alert sent to {data.name}."}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))



