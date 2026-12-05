import os
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("UFW_GUI_SECRET_KEY", "test-only-secret-key-at-least-32-bytes")

from backend.routers import admin_router, auth_router
from backend.services import auth_service, oidc_service


def test_oidc_config_and_strict_separation(monkeypatch):
    monkeypatch.setenv("UFW_GUI_OIDC_ENABLED", "true")
    monkeypatch.setenv("UFW_GUI_OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setenv("UFW_GUI_OIDC_CLIENT_ID", "ufw-web")
    monkeypatch.setenv("UFW_GUI_OIDC_DISPLAY_NAME", "Authentik")

    app = FastAPI()
    app.include_router(auth_router.router)
    app.include_router(admin_router.router)

    fake_users = {
        "super": {"password": auth_service.hash_password("SuperSecretPass123!"), "role": "superadmin", "auth_type": "local"},
        "alice": {"password": "!oidc-managed!", "role": "admin", "auth_type": "oidc"},
    }

    with (
        patch.object(auth_router, "load_users", return_value=fake_users),
        patch.object(auth_router, "get_token_version", return_value=1),
        patch.object(auth_router, "log_action", lambda *a, **kw: None),
        patch.object(admin_router, "load_users", return_value=fake_users),
        patch.object(admin_router, "log_action", lambda *a, **kw: None),
    ):
        client = TestClient(app)

        cfg = client.get("/api/auth/oidc/config")
        assert cfg.status_code == 200
        assert cfg.json() == {"enabled": True, "display_name": "Authentik"}

        # OIDC user cannot log in via local password
        res_pw = client.post("/api/auth/login", data={"username": "alice", "password": "anything"})
        assert res_pw.status_code == 403

        # Callback rejects unprovisioned user (no auto-provisioning)
        with patch.object(auth_router, "verify_callback_and_extract_username", return_value="bob"):
            cb_missing = client.get("/api/auth/oidc/callback?code=c&state=s", follow_redirects=False)
            assert cb_missing.status_code == 302
            assert "oidc_error=" in cb_missing.headers["location"]

        # Callback rejects local user
        with patch.object(auth_router, "verify_callback_and_extract_username", return_value="super"):
            cb_local = client.get("/api/auth/oidc/callback?code=c&state=s", follow_redirects=False)
            assert cb_local.status_code == 302
            assert "oidc_error=" in cb_local.headers["location"]

        # Callback succeeds for pre-created OIDC user
        with patch.object(auth_router, "verify_callback_and_extract_username", return_value="alice"):
            cb_ok = client.get("/api/auth/oidc/callback?code=c&state=s", follow_redirects=False)
            assert cb_ok.status_code == 302
            assert "oidc_token=" in cb_ok.headers["location"]

        # OIDC user cannot change local password
        app.dependency_overrides[auth_service.get_current_user] = lambda: {
            "username": "alice",
            "role": "admin",
            "auth_type": "oidc",
        }
        res_cp = client.post(
            "/api/auth/change-password",
            json={"current_password": "OldPassword123!", "new_password": "NewPassword123!"},
        )
        assert res_cp.status_code == 403

        # Users list returns auth_type
        app.dependency_overrides[auth_service.get_current_user] = lambda: {
            "username": "super",
            "role": "superadmin",
            "auth_type": "local",
        }
        users_res = client.get("/api/users")
        assert users_res.status_code == 200
        by_name = {u["username"]: u for u in users_res.json()}
        assert by_name["super"]["auth_type"] == "local"
        assert by_name["alice"]["auth_type"] == "oidc"


def _run_callback_with_claims(monkeypatch, id_claims: dict, userinfo_payload: dict | None = None):
    monkeypatch.setenv("UFW_GUI_OIDC_ENABLED", "true")
    monkeypatch.setenv("UFW_GUI_OIDC_ISSUER_URL", "https://authelia.example.com")
    monkeypatch.setenv("UFW_GUI_OIDC_CLIENT_ID", "ufw-web")
    monkeypatch.setenv("UFW_GUI_OIDC_USERNAME_CLAIM", "preferred_username")

    oidc_service._OIDC_STATES["state-1"] = {
        "ts": 1e12,
        "nonce": "nonce-1",
        "verifier": "verifier-1",
        "redirect_uri": "https://ufw.example.com/api/auth/oidc/callback",
    }

    disc = {
        "issuer": "https://authelia.example.com",
        "authorization_endpoint": "https://authelia.example.com/api/oidc/authorization",
        "token_endpoint": "https://authelia.example.com/api/oidc/token",
        "userinfo_endpoint": "https://authelia.example.com/api/oidc/userinfo",
        "jwks_uri": "https://authelia.example.com/jwks.json",
    }

    token_resp = MagicMock()
    token_resp.json.return_value = {"id_token": "fake.jwt.token", "access_token": "access-123"}

    userinfo_resp = MagicMock()
    userinfo_resp.json.return_value = userinfo_payload or {}

    fake_jwk_client = MagicMock()
    fake_jwk_client.get_signing_key_from_jwt.return_value = MagicMock(key="pubkey")

    with (
        patch.object(oidc_service, "_get_discovery", return_value=disc),
        patch.object(oidc_service.requests, "post", return_value=token_resp),
        patch.object(oidc_service.requests, "get", return_value=userinfo_resp) as mock_get,
        patch.object(oidc_service.jwt, "PyJWKClient", return_value=fake_jwk_client),
        patch.object(oidc_service.jwt, "decode", return_value={"nonce": "nonce-1", **id_claims}),
    ):
        username = oidc_service.verify_callback_and_extract_username("code-1", "state-1")
        return username, mock_get


def test_oidc_userinfo_fallback_for_authelia_sub(monkeypatch):
    username, mock_get = _run_callback_with_claims(
        monkeypatch,
        id_claims={"sub": "ae24b9de-ae97-42c8-b646-db37351f246f"},
        userinfo_payload={"sub": "ae24b9de-ae97-42c8-b646-db37351f246f", "preferred_username": "andre"},
    )
    assert username == "andre"
    mock_get.assert_called_once_with(
        "https://authelia.example.com/api/oidc/userinfo",
        headers={"Authorization": "Bearer access-123"},
        timeout=10,
    )


def test_oidc_userinfo_subject_mismatch_rejected(monkeypatch):
    with pytest.raises(ValueError, match="subject mismatch"):
        _run_callback_with_claims(
            monkeypatch,
            id_claims={"sub": "ae24b9de-ae97-42c8-b646-db37351f246f"},
            userinfo_payload={"sub": "different-sub", "preferred_username": "andre"},
        )


def test_oidc_skips_userinfo_when_claim_in_id_token(monkeypatch):
    username, mock_get = _run_callback_with_claims(
        monkeypatch,
        id_claims={"sub": "ae24b9de-ae97-42c8-b646-db37351f246f", "preferred_username": "andre"},
        userinfo_payload=None,
    )
    assert username == "andre"
    mock_get.assert_not_called()
