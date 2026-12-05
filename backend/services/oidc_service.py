"""OpenID Connect (OIDC) Discovery, PKCE S256, and ID Token verification."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import jwt
import requests

_DISCOVERY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_OIDC_STATES: dict[str, dict[str, Any]] = {}
_STATE_TTL_SECONDS = 300.0


def get_oidc_config() -> dict[str, Any]:
    enabled_raw = os.getenv("UFW_GUI_OIDC_ENABLED", "false").strip().lower()
    enabled = enabled_raw in {"1", "true", "yes", "on"}
    issuer = os.getenv("UFW_GUI_OIDC_ISSUER_URL", "").strip().rstrip("/")
    client_id = os.getenv("UFW_GUI_OIDC_CLIENT_ID", "").strip()
    client_secret = os.getenv("UFW_GUI_OIDC_CLIENT_SECRET", "").strip()
    redirect_uri = os.getenv("UFW_GUI_OIDC_REDIRECT_URI", "").strip()
    display_name = os.getenv("UFW_GUI_OIDC_DISPLAY_NAME", "SSO / OIDC").strip() or "SSO / OIDC"
    scopes = os.getenv("UFW_GUI_OIDC_SCOPES", "openid profile email").strip() or "openid profile email"
    username_claim = os.getenv("UFW_GUI_OIDC_USERNAME_CLAIM", "preferred_username").strip() or "preferred_username"

    configured = bool(enabled and issuer and client_id)
    return {
        "enabled": configured,
        "display_name": display_name,
        "issuer_url": issuer,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "scopes": scopes,
        "username_claim": username_claim,
    }


def _get_discovery(issuer_url: str) -> dict[str, Any]:
    now = time.monotonic()
    cached = _DISCOVERY_CACHE.get(issuer_url)
    if cached and (now - cached[0]) < 600.0:
        return cached[1]
    url = f"{issuer_url.rstrip('/')}/.well-known/openid-configuration"
    resp = requests.get(url, timeout=10)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict) or "authorization_endpoint" not in data or "token_endpoint" not in data:
        raise ValueError("Invalid OIDC discovery document.")
    _DISCOVERY_CACHE[issuer_url] = (now, data)
    return data


def _prune_expired_states() -> None:
    now = time.monotonic()
    expired = [k for k, v in _OIDC_STATES.items() if (now - v["ts"]) > _STATE_TTL_SECONDS]
    for k in expired:
        _OIDC_STATES.pop(k, None)


def create_authorization_url(default_redirect_uri: str) -> str:
    cfg = get_oidc_config()
    if not cfg["enabled"]:
        raise ValueError("OIDC authentication is not enabled.")
    disc = _get_discovery(cfg["issuer_url"])
    redirect_uri = cfg["redirect_uri"] or default_redirect_uri

    _prune_expired_states()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    _OIDC_STATES[state] = {
        "ts": time.monotonic(),
        "nonce": nonce,
        "verifier": verifier,
        "redirect_uri": redirect_uri,
    }

    params = {
        "response_type": "code",
        "client_id": cfg["client_id"],
        "redirect_uri": redirect_uri,
        "scope": cfg["scopes"],
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    sep = "&" if "?" in disc["authorization_endpoint"] else "?"
    return f"{disc['authorization_endpoint']}{sep}{urlencode(params)}"


def _fetch_userinfo(userinfo_endpoint: str, access_token: str, expected_sub: Any) -> dict[str, Any]:
    """Fetch OIDC UserInfo claims using the access token and verify subject matches id_token."""
    resp = requests.get(
        userinfo_endpoint,
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=10,
    )
    resp.raise_for_status()
    userinfo = resp.json()
    if not isinstance(userinfo, dict):
        raise ValueError("Invalid OIDC userinfo response.")
    if expected_sub and userinfo.get("sub") and userinfo.get("sub") != expected_sub:
        raise ValueError("OIDC userinfo subject mismatch.")
    return userinfo


def verify_callback_and_extract_username(code: str, state: str) -> str:
    cfg = get_oidc_config()
    if not cfg["enabled"]:
        raise ValueError("OIDC authentication is not enabled.")

    _prune_expired_states()
    st_entry = _OIDC_STATES.pop(state, None)
    if st_entry is None or (time.monotonic() - st_entry["ts"]) > _STATE_TTL_SECONDS:
        raise ValueError("Invalid or expired OIDC state.")

    disc = _get_discovery(cfg["issuer_url"])
    token_payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": st_entry["redirect_uri"],
        "client_id": cfg["client_id"],
        "code_verifier": st_entry["verifier"],
    }
    if cfg["client_secret"]:
        token_payload["client_secret"] = cfg["client_secret"]

    token_resp = requests.post(disc["token_endpoint"], data=token_payload, timeout=10)
    token_resp.raise_for_status()
    token_data = token_resp.json()
    id_token = token_data.get("id_token")
    if not id_token:
        raise ValueError("OIDC provider did not return an id_token.")

    jwks_uri = disc.get("jwks_uri")
    if not jwks_uri:
        raise ValueError("OIDC discovery missing jwks_uri.")

    jwk_client = jwt.PyJWKClient(jwks_uri)
    signing_key = jwk_client.get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256"],
        audience=cfg["client_id"],
        issuer=disc.get("issuer") or cfg["issuer_url"],
    )
    if claims.get("nonce") != st_entry["nonce"]:
        raise ValueError("OIDC nonce mismatch.")

    claim_name = cfg["username_claim"]
    effective_claims: dict[str, Any] = dict(claims)
    if not effective_claims.get(claim_name):
        userinfo_endpoint = disc.get("userinfo_endpoint")
        access_token = token_data.get("access_token")
        if userinfo_endpoint and access_token:
            userinfo = _fetch_userinfo(userinfo_endpoint, access_token, claims.get("sub"))
            for k, v in userinfo.items():
                if not effective_claims.get(k):
                    effective_claims[k] = v

    username = (
        effective_claims.get(claim_name)
        or effective_claims.get("preferred_username")
        or effective_claims.get("email")
        or effective_claims.get("sub")
    )
    if not username or not isinstance(username, str):
        raise ValueError("OIDC token missing username claim.")
    return username.strip()
