import os
import tempfile
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend import main
from backend.routers import auth_router
from backend.services import auth_service, database_service, filesystem_service


@pytest.fixture()
def isolated_app_env():
    orig_validated = getattr(main.app.state, "storage_validated", False)
    orig_initialized = getattr(main.app.state, "storage_initialized", False)
    orig_attempted = getattr(main.app.state, "storage_initialization_attempted", False)
    main.app.state.storage_validated = False
    main.app.state.storage_initialized = False
    main.app.state.storage_initialization_attempted = False
    auth_router._login_limiter._failures.clear()
    auth_router._setup_limiter._failures.clear()
    filesystem_service._TOKEN_VERSIONS.clear()

    with tempfile.TemporaryDirectory() as directory:
        os.chmod(directory, 0o700)
        db_path = os.path.join(directory, "stats.db")
        with (
            patch.object(filesystem_service, "DATA_DIR", directory),
            patch.object(
                filesystem_service,
                "USER_DATA_FILE",
                os.path.join(directory, "users.json"),
            ),
            patch.object(
                filesystem_service,
                "TEST_STATE_FILE",
                os.path.join(directory, "test_state.json"),
            ),
            patch.object(
                filesystem_service,
                "CONFIG_FILE",
                os.path.join(directory, "config.json"),
            ),
            patch.object(database_service, "DATA_DIR", directory),
            patch.object(database_service, "DB_FILE", db_path),
            patch.object(main, "start_background_monitors"),
        ):
            database_service.initialize_empty_database()
            filesystem_service.create_initial_admin(
                "admin", auth_service.hash_password("InitialStrongPass123!")
            )
            yield TestClient(main.app, base_url="https://testserver")

    auth_router._login_limiter._failures.clear()
    auth_router._setup_limiter._failures.clear()
    filesystem_service._TOKEN_VERSIONS.clear()
    main.app.state.storage_validated = orig_validated
    main.app.state.storage_initialized = orig_initialized
    main.app.state.storage_initialization_attempted = orig_attempted


def test_security_headers_present_on_responses(isolated_app_env):
    res = isolated_app_env.get("/api/health")
    assert res.status_code == 200
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("Referrer-Policy") == "no-referrer"
    assert "frame-ancestors 'none'" in (res.headers.get("Content-Security-Policy") or "")


def test_login_rate_limiting_blocks_after_five_failures(isolated_app_env):
    for _ in range(5):
        res = isolated_app_env.post(
            "/api/auth/login",
            data={"username": "admin", "password": "WrongPassword123!"},
        )
        assert res.status_code == 401

    blocked = isolated_app_env.post(
        "/api/auth/login",
        data={"username": "admin", "password": "InitialStrongPass123!"},
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


def test_setup_rate_limiting_blocks_after_five_failures(isolated_app_env):
    setup_token = "setup-token-at-least-32-chars-long-0123456789"
    with patch.dict(os.environ, {"UFW_GUI_SETUP_TOKEN": setup_token}):
        for _ in range(5):
            res = isolated_app_env.post(
                "/api/auth/setup",
                json={
                    "username": "admin2",
                    "password": "StrongPassword123!",
                    "setup_token": "wrong-token",
                },
            )
            assert res.status_code == 403

        blocked = isolated_app_env.post(
            "/api/auth/setup",
            json={
                "username": "admin2",
                "password": "StrongPassword123!",
                "setup_token": setup_token,
            },
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_logout_and_password_change_revoke_existing_tokens(isolated_app_env):
    login_res = isolated_app_env.post(
        "/api/auth/login",
        data={"username": "admin", "password": "InitialStrongPass123!"},
    )
    assert login_res.status_code == 200
    access_1 = login_res.json()["access_token"]
    refresh_1 = login_res.json()["refresh_token"]

    me_res = isolated_app_env.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {access_1}"}
    )
    assert me_res.status_code == 200

    logout_res = isolated_app_env.post(
        "/api/auth/logout", headers={"Authorization": f"Bearer {access_1}"}
    )
    assert logout_res.status_code == 200

    # Both access and refresh tokens from before logout are now revoked
    assert (
        isolated_app_env.get(
            "/api/auth/me", headers={"Authorization": f"Bearer {access_1}"}
        ).status_code
        == 401
    )
    assert (
        isolated_app_env.post(
            "/api/auth/refresh", data={"username": "admin", "password": refresh_1}
        ).status_code
        == 401
    )

    # Log in again and change password -> prior tokens revoked
    login_2 = isolated_app_env.post(
        "/api/auth/login",
        data={"username": "admin", "password": "InitialStrongPass123!"},
    ).json()
    access_2 = login_2["access_token"]
    cp_res = isolated_app_env.post(
        "/api/auth/change-password",
        headers={"Authorization": f"Bearer {access_2}"},
        json={
            "current_password": "InitialStrongPass123!",
            "new_password": "UpdatedStrongPass123!",
        },
    )
    assert cp_res.status_code == 200
    assert (
        isolated_app_env.get(
            "/api/auth/me", headers={"Authorization": f"Bearer {access_2}"}
        ).status_code
        == 401
    )


def test_telegram_token_format_validation(isolated_app_env):
    login_res = isolated_app_env.post(
        "/api/auth/login",
        data={"username": "admin", "password": "InitialStrongPass123!"},
    )
    token = login_res.json()["access_token"]

    bad = isolated_app_env.post(
        "/api/settings",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "tg_enabled": True,
            "tg_token": "not-a-valid-token/../../evil",
            "tg_chat_id": "12345",
        },
    )
    assert bad.status_code == 400
    assert "Invalid Telegram Bot Token format" in bad.json()["detail"]
