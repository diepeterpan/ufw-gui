"""Multi-channel notification service powered by Apprise."""

from __future__ import annotations

import html
import logging
import os
import re
import socket
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import apprise

from backend.services import filesystem_service

logger = logging.getLogger("ufw-gui.notifications")

SUPPORTED_CHANNEL_TYPES = {
    "telegram",
    "ntfy",
    "slack",
    "discord",
    "email",
    "webhook",
    "custom",
}

_SECRET_KEYS = {"bot_token", "token", "password", "webhook_url", "apprise_url"}


def _channels_file_path() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "notification_channels.json")


def _atomic_write_json(path: str, data: Any) -> None:
    import json

    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".notify-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def _clean_str(value: Any, max_len: int = 500) -> str:
    text = str(value or "").strip()
    if any(ch in text for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid control characters in notification configuration.")
    if len(text) > max_len:
        raise ValueError(f"Field exceeds maximum length ({max_len}).")
    return text


def build_apprise_url(channel_type: str, config: dict[str, Any]) -> str:
    """Build an Apprise-compatible notification URL from structured channel config."""
    ctype = str(channel_type or "").strip().lower()
    if ctype not in SUPPORTED_CHANNEL_TYPES:
        raise ValueError(f"Unsupported channel type: {ctype}")

    if ctype == "telegram":
        bot_token = _clean_str(config.get("bot_token"), 200)
        chat_id = _clean_str(config.get("chat_id"), 100)
        if not bot_token or not chat_id:
            raise ValueError("Telegram requires both Bot Token and Chat ID.")
        return f"tgram://{bot_token}/{chat_id}"

    if ctype == "ntfy":
        server = _clean_str(config.get("server_url") or "https://ntfy.sh", 300).rstrip("/")
        topic = _clean_str(config.get("topic"), 128).lstrip("/")
        token = _clean_str(config.get("token"), 256)
        priority = _clean_str(config.get("priority"), 20).lower()
        if not topic:
            raise ValueError("ntfy requires a Topic.")
        parsed = urlparse(server if "://" in server else f"https://{server}")
        if not parsed.netloc:
            raise ValueError("Invalid ntfy server URL.")
        scheme = "ntfys" if parsed.scheme == "https" else "ntfy"
        params: dict[str, str] = {"mode": "private" if token else "cloud"}
        if token:
            params["auth"] = "token"
            params["token"] = token
        if priority in {"min", "low", "default", "high", "urgent", "max"}:
            params["priority"] = "max" if priority == "urgent" else priority
        query = urlencode(params)
        return f"{scheme}://{parsed.netloc}/{quote(topic)}?{query}"

    if ctype == "slack":
        raw_url = _clean_str(config.get("webhook_url"), 400)
        if not raw_url:
            raise ValueError("Slack requires a Webhook URL (or slack:// URL).")
        if raw_url.startswith("slack://"):
            return raw_url
        m = re.match(
            r"^https://hooks\.slack\.com/services/([A-Za-z0-9]+)/([A-Za-z0-9]+)/([A-Za-z0-9]+)$",
            raw_url,
        )
        if not m:
            raise ValueError("Invalid Slack Incoming Webhook URL.")
        return f"slack://{m.group(1)}/{m.group(2)}/{m.group(3)}"

    if ctype == "discord":
        raw_url = _clean_str(config.get("webhook_url"), 400)
        if not raw_url:
            raise ValueError("Discord requires a Webhook URL (or discord:// URL).")
        if raw_url.startswith("discord://"):
            return raw_url
        m = re.match(
            r"^https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/(\d+)/([A-Za-z0-9_.-]+)$",
            raw_url,
        )
        if not m:
            raise ValueError("Invalid Discord Webhook URL.")
        return f"discord://{m.group(1)}/{m.group(2)}"

    if ctype == "email":
        host = _clean_str(config.get("smtp_host"), 255)
        port_raw = _clean_str(config.get("smtp_port") or "587", 10)
        security = _clean_str(config.get("security") or "starttls", 20).lower()
        username = _clean_str(config.get("username"), 200)
        password = _clean_str(config.get("password"), 200)
        from_email = _clean_str(config.get("from_email"), 200)
        to_email = _clean_str(config.get("to_email"), 200)
        if not host or not to_email:
            raise ValueError("Email requires SMTP Host and To Email.")
        if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
            raise ValueError("SMTP Port must be between 1 and 65535.")
        scheme = "mailtos" if security in {"tls", "ssl", "starttls"} else "mailto"
        auth = ""
        if username:
            auth = f"{quote(username, safe='')}:{quote(password, safe='')}@" if password else f"{quote(username, safe='')}@"
        effective_from = from_email or (username if "@" in username else "ufw-management@localhost")
        params: dict[str, str] = {"to": to_email, "from": effective_from}
        if security == "starttls":
            params["mode"] = "starttls"
        elif security in {"tls", "ssl"}:
            params["mode"] = "ssl"
        else:
            params["mode"] = "insecure"
        return f"{scheme}://{auth}{host}:{port_raw}?{urlencode(params)}"

    if ctype == "webhook":
        raw_url = _clean_str(config.get("webhook_url"), 400)
        auth_header = _clean_str(config.get("token"), 300)
        if not raw_url:
            raise ValueError("Generic Webhook requires an http(s):// URL.")
        parsed = urlparse(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Generic Webhook URL must start with http:// or https://.")
        scheme = "jsons" if parsed.scheme == "https" else "json"
        path_part = parsed.path or "/"
        query_part = f"?{parsed.query}" if parsed.query else ""
        if auth_header:
            sep = "&" if query_part else "?"
            hdr_val = auth_header if " " in auth_header else f"Bearer {auth_header}"
            query_part = f"{query_part}{sep}{urlencode({'+Authorization': hdr_val})}"
        return f"{scheme}://{parsed.netloc}{path_part}{query_part}"

    # custom
    custom_url = _clean_str(config.get("apprise_url"), 500)
    if "://" not in custom_url:
        raise ValueError("Custom Apprise URL must include a scheme (e.g. gotify://...).")
    return custom_url


def _migrate_legacy_telegram_if_needed(path: str) -> list[dict[str, Any]]:
    """Seed notification_channels.json once from legacy Telegram config if present."""
    try:
        cfg = filesystem_service.load_config()
    except (OSError, ValueError):
        return []
    if not isinstance(cfg, dict):
        return []
    token = str(cfg.get("tg_token") or "").strip()
    chat_id = str(cfg.get("tg_chat_id") or "").strip()
    if not token or not chat_id:
        return []

    migrated = [
        {
            "id": uuid.uuid4().hex[:12],
            "name": "Telegram",
            "type": "telegram",
            "enabled": bool(cfg.get("tg_enabled", False)),
            "config": {"bot_token": token, "chat_id": chat_id},
            "events": {
                "audit": bool(cfg.get("notify_audit", True)),
                "intrusion": bool(cfg.get("notify_intrusion", False)),
            },
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    ]
    try:
        _atomic_write_json(path, migrated)
    except OSError as exc:
        logger.warning("Could not persist migrated Telegram channel (%s).", type(exc).__name__)
    return migrated


def load_channels() -> list[dict[str, Any]]:
    import json

    path = _channels_file_path()
    if not os.path.exists(path):
        return _migrate_legacy_telegram_if_needed(path)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (OSError, ValueError) as exc:
        logger.warning("Could not load notification channels (%s).", type(exc).__name__)
        return []


def save_channels(channels: list[dict[str, Any]]) -> None:
    _atomic_write_json(_channels_file_path(), channels)


def mask_channel(ch: dict[str, Any]) -> dict[str, Any]:
    """Return channel metadata with secret config values redacted for API responses."""
    raw_cfg = ch.get("config") if isinstance(ch.get("config"), dict) else {}
    masked_cfg: dict[str, Any] = {}
    has_secret = False
    for k, v in raw_cfg.items():
        if k in _SECRET_KEYS and v:
            has_secret = True
            masked_cfg[f"{k}_configured"] = True
        else:
            masked_cfg[k] = v
    return {
        "id": ch.get("id", ""),
        "name": ch.get("name", ""),
        "type": ch.get("type", "webhook"),
        "enabled": bool(ch.get("enabled", True)),
        "config": masked_cfg,
        "secret_configured": has_secret,
        "events": ch.get("events") if isinstance(ch.get("events"), dict) else {"audit": True, "intrusion": True},
        "created_at": ch.get("created_at", ""),
    }


def upsert_channel(
    *,
    channel_id: str | None,
    name: str,
    channel_type: str,
    enabled: bool,
    config: dict[str, Any],
    events: dict[str, bool],
) -> dict[str, Any]:
    channels = load_channels()
    clean_name = _clean_str(name, 80) or channel_type.upper()
    ctype = str(channel_type or "").strip().lower()

    existing = next((c for c in channels if c.get("id") == channel_id), None) if channel_id else None
    merged_cfg: dict[str, Any] = {}
    if existing and isinstance(existing.get("config"), dict):
        merged_cfg.update(existing["config"])
    for k, v in (config or {}).items():
        if k.endswith("_configured"):
            continue
        if k in _SECRET_KEYS and not str(v or "").strip() and k in merged_cfg:
            continue
        merged_cfg[k] = v

    # Validate Apprise URL builds cleanly before saving
    build_apprise_url(ctype, merged_cfg)

    clean_events = {
        "audit": bool(events.get("audit", True)),
        "intrusion": bool(events.get("intrusion", True)),
    }

    if existing is not None:
        existing["name"] = clean_name
        existing["type"] = ctype
        existing["enabled"] = bool(enabled)
        existing["config"] = merged_cfg
        existing["events"] = clean_events
        save_channels(channels)
        return existing

    record = {
        "id": uuid.uuid4().hex[:12],
        "name": clean_name,
        "type": ctype,
        "enabled": bool(enabled),
        "config": merged_cfg,
        "events": clean_events,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    channels.append(record)
    save_channels(channels)
    return record


def delete_channel(channel_id: str) -> bool:
    channels = load_channels()
    remaining = [c for c in channels if c.get("id") != channel_id]
    if len(remaining) == len(channels):
        return False
    save_channels(remaining)
    return True


def _load_inline_logo_svg(size: int = 24) -> str:
    """Return our favicon.svg sized for email HTML headers, or empty string if missing."""
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    for rel in ("static/favicon.svg", "frontend/public/favicon.svg", "frontend/dist/favicon.svg"):
        candidate = os.path.join(base, rel)
        if os.path.isfile(candidate):
            try:
                with open(candidate, "r", encoding="utf-8") as fh:
                    svg = fh.read().strip()
                return svg.replace(
                    "<svg ",
                    f"<svg width='{size}' height='{size}' style='vertical-align:middle;margin-right:8px;' ",
                    1,
                )
            except OSError:
                pass
    return ""


def _format_notification(
    title: str,
    body: str,
    event_type: str,
    channel_type: str,
) -> tuple[str, str, apprise.NotifyFormat, apprise.NotifyType]:
    """Format a branded UFW Management notification tailored to the channel type."""
    host = socket.gethostname() or "unknown"
    now_local = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    is_intrusion = event_type == "intrusion"
    icon = "🚨" if is_intrusion else "🛡️"
    notify_type = apprise.NotifyType.WARNING if is_intrusion else apprise.NotifyType.INFO
    full_title = f"{icon} UFW Management — {title}"
    ctype = str(channel_type or "").lower()

    if ctype == "email":
        accent = "#dc2626" if is_intrusion else "#2563eb"
        event_label = "INTRUSION ALERT" if is_intrusion else "FIREWALL AUDIT"
        lines_html = "".join(
            f"<div style='margin:4px 0;color:#1e293b;font-size:14px;'>{html.escape(line)}</div>"
            for line in body.splitlines()
            if line.strip()
        )
        logo_svg = _load_inline_logo_svg(size=24)
        header_icon = logo_svg if logo_svg else icon
        html_body = (
            "<div style='font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;"
            "max-width:560px;margin:0 auto;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;'>"
            "<div style='background:#0f172a;color:#f8fafc;padding:14px 18px;'>"
            f"<div style='font-size:16px;font-weight:700;'>{header_icon}UFW Management "
            "<span style='font-size:12px;font-weight:400;color:#94a3b8;'>(Uncomplicated Firewall)</span></div>"
            f"<div style='margin-top:6px;display:inline-block;background:{accent};color:#ffffff;"
            f"font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;'>{event_label}</div>"
            "</div>"
            "<div style='padding:16px 18px;background:#ffffff;'>"
            f"<h3 style='margin:0 0 10px;color:#0f172a;font-size:15px;'>{html.escape(title)}</h3>"
            f"{lines_html}"
            "<hr style='border:none;border-top:1px solid #e2e8f0;margin:14px 0 10px;' />"
            "<div style='font-size:12px;color:#64748b;'>"
            f"<strong>Host:</strong> {html.escape(host)} &nbsp;|&nbsp; "
            f"<strong>Time:</strong> {html.escape(now_local)}"
            "</div></div></div>"
        )
        return full_title, html_body, apprise.NotifyFormat.HTML, notify_type

    if ctype in {"telegram", "slack", "discord"}:
        md_lines = [f"• {line}" for line in body.splitlines() if line.strip()]
        md_body = (
            f"**Host:** `{host}`\n"
            f"**Event:** `{event_type.upper()}`\n"
            f"**Time:** {now_local}\n\n"
            + "\n".join(md_lines)
        )
        return full_title, md_body, apprise.NotifyFormat.MARKDOWN, notify_type

    txt_body = (
        f"Host: {host}\n"
        f"Event: {event_type.upper()}\n"
        f"Time: {now_local}\n"
        f"{body}"
    )
    return full_title, txt_body, apprise.NotifyFormat.TEXT, notify_type


def notify_all(title: str, body: str, event_type: str = "audit") -> bool:
    """Send a notification via Apprise to all enabled channels subscribed to event_type."""
    channels = load_channels()
    grouped: dict[apprise.NotifyFormat, tuple[str, str, apprise.NotifyType, list[str]]] = {}
    for ch in channels:
        if not ch.get("enabled", True):
            continue
        events = ch.get("events") if isinstance(ch.get("events"), dict) else {}
        if not events.get(event_type, True):
            continue
        ctype = str(ch.get("type") or "")
        try:
            url = build_apprise_url(ctype, ch.get("config") or {})
        except ValueError:
            continue
        fmt_title, fmt_body, body_fmt, notify_type = _format_notification(
            title, body, event_type, ctype
        )
        if body_fmt not in grouped:
            grouped[body_fmt] = (fmt_title, fmt_body, notify_type, [])
        grouped[body_fmt][3].append(url)

    if not grouped:
        return False

    any_ok = False
    for body_fmt, (fmt_title, fmt_body, notify_type, urls) in grouped.items():
        apobj = apprise.Apprise()
        for url in urls:
            apobj.add(url)
        try:
            if apobj.notify(
                title=fmt_title,
                body=fmt_body,
                body_format=body_fmt,
                notify_type=notify_type,
            ):
                any_ok = True
        except Exception as exc:
            logger.error("Apprise notification dispatch failed (%s).", type(exc).__name__)
    return any_ok


def test_single_channel(channel_type: str, config: dict[str, Any], name: str = "Test") -> bool:
    """Send a test notification to a single channel configuration."""
    url = build_apprise_url(channel_type, config)
    apobj = apprise.Apprise()
    if not apobj.add(url):
        raise ValueError("Apprise rejected the channel URL.")
    fmt_title, fmt_body, body_fmt, notify_type = _format_notification(
        "Test Alert",
        f"Channel '{name}' is connected and working.",
        "audit",
        channel_type,
    )
    ok = apobj.notify(
        title=fmt_title,
        body=fmt_body,
        body_format=body_fmt,
        notify_type=notify_type,
    )
    if not ok:
        raise RuntimeError("Notification delivery failed. Check credentials/URL and connectivity.")
    return True
