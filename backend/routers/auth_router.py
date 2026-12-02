"""
UFW-WEB - Authentication router
"""

import os
import secrets
import sqlite3

from fastapi import APIRouter, Body, Depends, HTTPException, Request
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
    change_own_password,
    create_initial_admin,
    load_users,
)
from backend.utils.validators import is_valid_new_password, is_valid_username

current_user_dependency = Depends(get_current_user)
password_form_dependency = Depends()

router = APIRouter(prefix="/api/auth", tags=["Auth"])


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
async def login(form_data: OAuth2PasswordRequestForm = password_form_dependency):
    users = load_users()
    u = users.get(form_data.username)
    if not u or not verify_password(form_data.password, u["password"]):
        raise HTTPException(status_code=401, detail="Incorrect username or password")

    role = u.get("role", "admin")
    access_token = create_access_token(form_data.username, role)
    refresh_token = create_refresh_token(form_data.username)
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

    role = users[username].get("role", "admin")
    new_access = create_access_token(username, role)
    new_refresh = create_refresh_token(username)
    return {
        "access_token": new_access,
        "refresh_token": new_refresh,
        "token_type": "bearer",
    }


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
    if not record or not verify_password(current_password, record["password"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    try:
        result = change_own_password(user["username"], hash_password(new_password))
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="User database is unavailable") from exc
    if result == "not_found":
        raise HTTPException(status_code=404, detail="User not found")

    log_action(user["username"], "CHANGE_OWN_PASSWORD", user["username"])
    return {"status": "success"}
