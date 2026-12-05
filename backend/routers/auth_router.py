"""
UFW-WEB - Authentication router
"""

import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque

from urllib.parse import urlencode

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm

from backend.services.auth_service import (
    SECRET_KEY,
    create_access_token,
    create_refresh_token,
    get_current_user,
    hash_password,
    verify_password,
)
from backend.services.database_service import (
    initialize_empty_database,
    is_empty_uninitialized_data_dir,
    log_action,
)
from backend.services.filesystem_service import (
    bump_token_version,
    change_own_password,
    create_initial_admin,
    get_token_version,
    load_users,
)
from backend.services.oidc_service import (
    create_authorization_url,
    get_oidc_config,
    verify_callback_and_extract_username,
)
from backend.utils.validators import is_valid_new_password, is_valid_username

current_user_dependency = Depends(get_current_user)
password_form_dependency = Depends()

router = APIRouter(prefix="/api/auth", tags=["Auth"])


class _FailureRateLimiter:
    """In-memory sliding-window rate limiter for failed authentication attempts."""

    def __init__(self, max_failures: int, window_seconds: int) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._failures[key]
        cutoff = now - self.window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def check(self, key: str) -> None:
        now = time.monotonic()
        q = self._prune(key, now)
        if len(q) >= self.max_failures:
            retry_after = max(1, int(self.window_seconds - (now - q[0])))
            raise HTTPException(
                status_code=429,
                detail="Too many failed attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        q = self._prune(key, now)
        q.append(now)

    def clear(self, key: str) -> None:
        self._failures.pop(key, None)


_login_limiter = _FailureRateLimiter(max_failures=5, window_seconds=60)
_setup_limiter = _FailureRateLimiter(max_failures=5, window_seconds=300)


def _client_key(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


@router.get("/setup-needed")
async def is_setup_needed(request: Request):
    app = request.scope.get("app")
    if app is not None and not getattr(app.state, "storage_validated", False):
        if (
            not getattr(app.state, "storage_initialized", False)
            and is_empty_uninitialized_data_dir()
        ):
            return {"setup_needed": True, "storage_initialized": False}
        raise HTTPException(
            status_code=503, detail="Persistent recovery storage is unavailable"
        )
    users = load_users()
    return {"setup_needed": len(users) == 0}


@router.post("/setup")
async def setup_admin(
    request: Request,
    username: str = Body(..., max_length=64),
    password: str = Body(..., min_length=12, max_length=72),
    setup_token: str = Body("", max_length=256),
    init_storage: bool = Body(False),
):
    client_ip = _client_key(request)
    _setup_limiter.check(client_ip)
    # Trust only the ASGI server's scheme, never a client-supplied header here.
    # A TLS-terminating proxy must be explicitly trusted by the ASGI server.
    if request.url.scheme != "https":
        raise HTTPException(status_code=403, detail="Admin setup requires HTTPS")
    configured = os.getenv("UFW_GUI_SETUP_TOKEN", "")
    if (
        not 32 <= len(configured) <= 256
        or not configured.isascii()
        or configured == SECRET_KEY
    ):
        raise HTTPException(status_code=503, detail="Admin setup is unavailable")
    if not setup_token.isascii() or not secrets.compare_digest(configured, setup_token):
        _setup_limiter.record_failure(client_ip)
        raise HTTPException(status_code=403, detail="Admin setup is not authorized")

    if len(username) > 64 or not is_valid_username(username):
        raise HTTPException(status_code=400, detail="Invalid username format")
    if not is_valid_new_password(password):
        raise HTTPException(status_code=400, detail="Invalid password length")

    app = request.scope.get("app")
    storage_ready = True if app is None else bool(getattr(app.state, "storage_validated", False))
    clean_init_storage = init_storage if isinstance(init_storage, bool) else False
    if not storage_ready:
        if (
            getattr(app.state, "storage_initialized", False)
            or not is_empty_uninitialized_data_dir()
        ):
            raise HTTPException(
                status_code=503, detail="Persistent recovery storage is unavailable"
            )
        if not clean_init_storage:
            raise HTTPException(
                status_code=400,
                detail="Persistent storage initialization confirmation is required",
            )
        initialize_empty_database()
        if hasattr(app.state, "storage_validation_lock"):
            from backend.main import (
                ensure_persistent_storage_validated,
                start_background_monitors,
            )

            app.state.storage_initialization_attempted = False
            await ensure_persistent_storage_validated(app)
            start_background_monitors(app)

    users = load_users()
    if len(users) > 0:
        raise HTTPException(status_code=400, detail="Admin already exists")

    if not create_initial_admin(username, hash_password(password)):
        raise HTTPException(status_code=400, detail="Admin already exists")
    log_action(username, "SETUP", "Superadmin created")
    return {"status": "success"}


@router.post("/login")
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = password_form_dependency,
):
    client_ip = _client_key(request)
    _login_limiter.check(client_ip)
    users = load_users()
    u = users.get(form_data.username)
    if u and u.get("auth_type", "local") == "oidc":
        raise HTTPException(
            status_code=403,
            detail="This account uses OIDC authentication.",
        )
    if not u or not verify_password(form_data.password, u["password"]):
        _login_limiter.record_failure(client_ip)
        raise HTTPException(status_code=401, detail="Incorrect username or password")

    _login_limiter.clear(client_ip)
    role = u.get("role", "admin")
    tv = get_token_version(form_data.username)
    access_token = create_access_token(form_data.username, role, token_version=tv)
    refresh_token = create_refresh_token(form_data.username, token_version=tv)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@router.post("/refresh")
async def refresh_token(
    form_data: OAuth2PasswordRequestForm = password_form_dependency,
):
    from backend.services.auth_service import verify_refresh_token

    refresh = verify_refresh_token(form_data.password)
    if not refresh:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    username = refresh.get("sub")
    users = load_users()
    if username not in users:
        raise HTTPException(status_code=401, detail="User not found")
    tv = get_token_version(username)
    if refresh.get("tv", 1) != tv:
        raise HTTPException(status_code=401, detail="Refresh token has been revoked")

    role = users[username].get("role", "admin")
    new_access = create_access_token(username, role, token_version=tv)
    new_refresh = create_refresh_token(username, token_version=tv)
    return {
        "access_token": new_access,
        "refresh_token": new_refresh,
        "token_type": "bearer",
    }


@router.post("/logout")
async def logout_user(user=current_user_dependency):
    """Revoke all existing access and refresh tokens for the current user."""
    bump_token_version(user["username"])
    return {"status": "success"}


@router.get("/me")
async def get_me(user=current_user_dependency):
    return user


@router.post("/change-password")
async def change_password(
    current_password: str = Body(..., max_length=72),
    new_password: str = Body(..., max_length=72),
    user=current_user_dependency,
):
    if not current_password:
        raise HTTPException(status_code=400, detail="Current password is required")
    if not is_valid_new_password(new_password):
        raise HTTPException(
            status_code=400,
            detail="New password must be 12-72 characters (up to 72 UTF-8 bytes)",
        )

    users = load_users()
    record = users.get(user["username"])
    if record and record.get("auth_type", "local") == "oidc":
        raise HTTPException(status_code=403, detail="OIDC accounts cannot change local password")
    if not record or not verify_password(current_password, record["password"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    try:
        result = change_own_password(user["username"], hash_password(new_password))
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="User database is unavailable") from exc
    if result == "not_found":
        raise HTTPException(status_code=404, detail="User not found")

    bump_token_version(user["username"])
    log_action(user["username"], "CHANGE_OWN_PASSWORD", user["username"])
    return {"status": "success"}


@router.get("/oidc/config")
async def oidc_public_config():
    cfg = get_oidc_config()
    return {
        "enabled": cfg["enabled"],
        "display_name": cfg["display_name"],
    }


@router.get("/oidc/login")
async def oidc_login(request: Request):
    default_cb = f"{str(request.base_url).rstrip('/')}/api/auth/oidc/callback"
    try:
        auth_url = create_authorization_url(default_cb)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse(url=auth_url, status_code=302)


@router.get("/oidc/callback")
async def oidc_callback(
    code: str = "",
    state: str = "",
    error: str = "",
):
    if error:
        return RedirectResponse(url=f"/?{urlencode({'oidc_error': error})}", status_code=302)
    if not code or not state:
        return RedirectResponse(
            url=f"/?{urlencode({'oidc_error': 'Missing OIDC authorization code or state'})}",
            status_code=302,
        )
    try:
        username = verify_callback_and_extract_username(code, state)
    except Exception as exc:
        return RedirectResponse(
            url=f"/?{urlencode({'oidc_error': str(exc)})}",
            status_code=302,
        )

    users = load_users()
    u = users.get(username)
    if not u:
        return RedirectResponse(
            url=f"/?{urlencode({'oidc_error': f'User {username} is not provisioned in UFW Management'})}",
            status_code=302,
        )
    if u.get("auth_type", "local") != "oidc":
        return RedirectResponse(
            url=f"/?{urlencode({'oidc_error': 'Local users cannot sign in via OIDC'})}",
            status_code=302,
        )

    role = u.get("role", "admin")
    tv = get_token_version(username)
    access_token = create_access_token(username, role, token_version=tv)
    log_action(username, "LOGIN_OIDC", f"{username} ({role})")
    return RedirectResponse(url=f"/?{urlencode({'oidc_token': access_token})}", status_code=302)
