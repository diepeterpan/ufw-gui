"""Audit & Compliance posture evaluation, PDF generation, and report archive integrity."""

from __future__ import annotations

import hashlib
import io
import os
import re
import socket
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF
from fpdf.fonts import FontFace

from backend.services import (
    blocklists_service,
    database_service,
    disabled_rules_service,
    filesystem_service,
    inactive_rules_service,
    network_service,
    port_scanner_service,
    schedules_service,
    system_diagnostics,
)

_SENSITIVE_PORTS = {
    "22": "SSH",
    "23": "Telnet",
    "2375": "Docker API (unencrypted)",
    "2376": "Docker API (TLS)",
    "3306": "MySQL",
    "3389": "RDP",
    "5432": "PostgreSQL",
    "6379": "Redis",
    "9200": "Elasticsearch",
    "11211": "Memcached",
    "27017": "MongoDB",
}


def _reports_dir() -> str:
    return os.path.join(filesystem_service.DATA_DIR, "reports")


def get_host_uptime() -> dict[str, Any]:
    """Read host uptime from /proc/uptime."""
    seconds = 0.0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            raw = fh.read().strip().split()[0]
            seconds = max(0.0, float(raw))
    except (OSError, ValueError, IndexError):
        seconds = 0.0

    total_mins = int(seconds // 60)
    days, rem_mins = divmod(total_mins, 1440)
    hours, mins = divmod(rem_mins, 60)
    if days > 0:
        human = f"{days}d {hours}h {mins}m"
    elif hours > 0:
        human = f"{hours}h {mins}m"
    else:
        human = f"{mins}m"
    return {"seconds": round(seconds, 1), "human": human}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_report_archive() -> dict[str, Any]:
    """Check every DB-recorded compliance report against /app/data/reports on disk."""
    reports = database_service.list_compliance_reports(limit=200)
    rdir = _reports_dir()
    enriched: list[dict[str, Any]] = []
    missing_or_tampered: list[dict[str, Any]] = []

    for rec in reports:
        fname = os.path.basename(str(rec.get("filename") or ""))
        fpath = os.path.join(rdir, fname)
        if not fname or not os.path.isfile(fpath):
            status = "missing"
        else:
            try:
                actual_sha = _sha256_file(fpath)
                status = "available" if actual_sha == rec.get("sha256") else "tampered"
            except OSError:
                status = "missing"

        item = {**rec, "status": status}
        enriched.append(item)
        if status in {"missing", "tampered"}:
            missing_or_tampered.append(item)

    return {
        "reports": enriched,
        "missing_or_tampered": missing_or_tampered,
        "integrity_ok": len(missing_or_tampered) == 0,
    }


def _parse_iso_dt(raw: str | None) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _extract_rule_ports(to_field: str) -> list[str]:
    text = str(to_field or "").split("/", 1)[0].strip()
    ports: list[str] = []
    for part in text.split(","):
        p = part.strip()
        if p.isdigit():
            ports.append(p)
    return ports


async def build_compliance_snapshot(stale_days: int = 30) -> dict[str, Any]:
    """Collect live host/firewall telemetry and evaluate security posture."""
    from backend.routers import ufw_router

    sys_user = {"username": "compliance", "role": "superadmin"}
    uptime = get_host_uptime()
    hostname = socket.gethostname()

    try:
        sys_info = await ufw_router.get_system_info(user=sys_user)
    except Exception:
        sys_info = {"ufw": {}}
    ufw_info = sys_info.get("ufw", {}) if isinstance(sys_info, dict) else {}
    defaults = ufw_info.get("defaults", {}) if isinstance(ufw_info.get("defaults"), dict) else {}

    try:
        rules_data = await ufw_router.get_rules(user=sys_user)
        rules = rules_data.get("rules", []) if isinstance(rules_data, dict) else []
    except Exception:
        rules = []

    try:
        hits_data = await ufw_router.get_rules_hits(user=sys_user)
        hits_map = hits_data.get("hits", {}) if isinstance(hits_data, dict) else {}
    except Exception:
        hits_map = {}

    try:
        diag = system_diagnostics.collect_diagnostics()
    except Exception:
        diag = {}

    try:
        ports_data = await port_scanner_service.get_listening_ports(force_refresh=False)
    except Exception:
        ports_data = {"ports": []}

    disabled_rules = disabled_rules_service.load_disabled_rules()
    inactive_rules = inactive_rules_service.load_inactive_rules()
    schedules = schedules_service.load_schedules()
    bl_state = blocklists_service.load_blocklists_state()
    try:
        bl_hits = await blocklists_service.get_blocklist_rule_hits()
    except Exception:
        bl_hits = {}

    try:
        net_topo = await network_service.get_network_topology(force_refresh=False)
    except Exception:
        net_topo = {"summary": {}, "forwarding": {"ipv4": False, "ipv6": False}}

    stats_24h = database_service.get_stats_last_24h()
    recent_audits = database_service.get_audit_logs(limit=15)
    archive = verify_report_archive()

    # Rule hit analysis
    rules_with_hits: list[dict[str, Any]] = []
    zero_hit_rules: list[dict[str, Any]] = []
    broad_sensitive_rules: list[dict[str, Any]] = []

    for r in rules:
        rid = str(r.get("id") or "")
        hit = hits_map.get(rid) or {"packets": 0, "bytes": 0}
        pkts = int(hit.get("packets", 0) or 0)
        entry = {
            "id": rid,
            "to": r.get("to", ""),
            "action": r.get("action", ""),
            "from": r.get("from", "Anywhere"),
            "interface": r.get("interface", ""),
            "comment": r.get("comment", ""),
            "packets": pkts,
            "bytes": int(hit.get("bytes", 0) or 0),
        }
        if pkts > 0:
            rules_with_hits.append(entry)
        else:
            zero_hit_rules.append(entry)

        action_str = str(r.get("action") or "").upper()
        from_str = str(r.get("from") or "Anywhere").strip()
        if action_str.startswith("ALLOW") and "IN" in action_str and from_str in {"Anywhere", "Anywhere (v6)", "0.0.0.0/0", "::/0"}:
            for port_num in _extract_rule_ports(str(r.get("to") or "")):
                if port_num in _SENSITIVE_PORTS:
                    broad_sensitive_rules.append(
                        {
                            **entry,
                            "port": port_num,
                            "service": _SENSITIVE_PORTS[port_num],
                        }
                    )

    # Stale disabled rules
    now_utc = datetime.now(timezone.utc)
    stale_disabled: list[dict[str, Any]] = []
    for dr in disabled_rules:
        dt = _parse_iso_dt(dr.get("disabled_at"))
        age_days = int((now_utc - dt).total_seconds() // 86400) if dt else 0
        if age_days >= stale_days:
            stale_disabled.append(
                {
                    "id": dr.get("id"),
                    "to": dr.get("to") or dr.get("rule", {}).get("port") or "-",
                    "action": dr.get("action") or dr.get("rule", {}).get("action") or "-",
                    "from": dr.get("from") or dr.get("rule", {}).get("src_ip") or "Anywhere",
                    "disabled_at": dr.get("disabled_at"),
                    "age_days": age_days,
                }
            )

    # Listening ports exposure
    all_ports = ports_data.get("ports", []) if isinstance(ports_data, dict) else []
    exposed_host_ports: list[dict[str, Any]] = []
    docker_nat_ports: list[dict[str, Any]] = []
    for p in all_ports:
        if p.get("docker_published"):
            docker_nat_ports.append(
                {
                    "port": p.get("port"),
                    "proto": p.get("proto"),
                    "process": p.get("process") or "docker-proxy",
                    "address": p.get("address") or "*",
                }
            )
        elif p.get("exposure") in {"public", "exposed"} or str(p.get("address") or "") in {"0.0.0.0", "::", "*"}:
            if not p.get("ufw_matched"):
                exposed_host_ports.append(
                    {
                        "port": p.get("port"),
                        "proto": p.get("proto"),
                        "process": p.get("process") or "unknown",
                        "address": p.get("address") or "*",
                    }
                )

    # Findings & Posture Score
    findings: list[dict[str, str]] = []
    score = 100

    ufw_status = str(ufw_info.get("status") or "unknown").lower()
    if ufw_status != "active":
        score -= 35
        findings.append(
            {
                "severity": "critical",
                "title": "Firewall is Inactive",
                "detail": f"UFW status is '{ufw_status}'. Host traffic is not filtered by UFW.",
            }
        )

    def_in = str(defaults.get("incoming") or "unknown").lower()
    if def_in not in {"deny", "reject"}:
        score -= 20
        findings.append(
            {
                "severity": "high",
                "title": "Permissive Default Incoming Policy",
                "detail": f"Default incoming policy is '{def_in}'. CIS best practice recommends 'deny' or 'reject'.",
            }
        )

    ufw_logging = str(ufw_info.get("logging") or "off").lower()
    if ufw_logging == "off":
        score -= 10
        findings.append(
            {
                "severity": "medium",
                "title": "Firewall Logging Disabled",
                "detail": "UFW logging is 'off'. Enable at least 'low' logging for audit visibility.",
            }
        )

    if broad_sensitive_rules:
        penalty = min(25, len(broad_sensitive_rules) * 10)
        score -= penalty
        ports_desc = ", ".join(f"{r['port']}/tcp ({r['service']})" for r in broad_sensitive_rules[:5])
        findings.append(
            {
                "severity": "high",
                "title": "Overly Broad Rules on Sensitive Ports",
                "detail": f"{len(broad_sensitive_rules)} ALLOW IN Anywhere rule(s) expose sensitive services: {ports_desc}. Restrict by source IP/CIDR.",
            }
        )

    ipv6_cfg = str((diag.get("ufw") or {}).get("ipv6_config") or "unknown").lower()
    ipv6_kernel = bool((diag.get("ufw") or {}).get("ipv6_kernel", False))
    if ipv6_cfg == "no" and ipv6_kernel:
        score -= 5
        findings.append(
            {
                "severity": "low",
                "title": "IPv6 Kernel Enabled Without UFW IPv6 Filtering",
                "detail": "Kernel IPv6 is active while /etc/default/ufw has IPV6=no.",
            }
        )

    if not archive["integrity_ok"]:
        score -= 10
        missing_names = ", ".join(m["filename"] for m in archive["missing_or_tampered"][:5])
        findings.append(
            {
                "severity": "high",
                "title": "Archived Compliance Reports Missing or Modified",
                "detail": f"{len(archive['missing_or_tampered'])} previously archived report(s) failed disk/SHA-256 verification: {missing_names}.",
            }
        )

    if stale_disabled:
        findings.append(
            {
                "severity": "info",
                "title": f"{len(stale_disabled)} Stale Disabled Rule(s) (>= {stale_days}d)",
                "detail": "Review old disabled rules for permanent removal to reduce rule clutter.",
            }
        )

    if uptime["seconds"] < 3600:
        findings.append(
            {
                "severity": "info",
                "title": f"Recent Host Boot (Uptime: {uptime['human']})",
                "detail": "Kernel iptables hit counters reset on reboot/reload; 0-hit counts may not reflect long-term usage.",
            }
        )

    score = max(0, min(100, score))
    grade = "Strong" if score >= 85 else "Moderate" if score >= 60 else "Needs Attention"

    # Blocklists summary
    feeds = bl_state.get("feeds", [])
    bl_rules = bl_state.get("rules", [])
    feed_errors = [f for f in feeds if f.get("last_error")]
    bl_summary = {
        "feed_count": len(feeds),
        "rule_count": len(bl_rules),
        "total_entries": sum(int(f.get("entry_count", 0) or 0) for f in feeds),
        "feed_errors": [{"name": f.get("name"), "error": f.get("last_error")} for f in feed_errors],
        "total_hits": sum(int((bl_hits.get(r.get("id")) or {}).get("packets", 0)) for r in bl_rules),
    }

    return {
        "generated_at": now_utc.isoformat(),
        "hostname": hostname,
        "uptime": uptime,
        "stale_days": stale_days,
        "posture_score": score,
        "posture_grade": grade,
        "ufw": {
            "status": ufw_status,
            "version": ufw_info.get("version", "unknown"),
            "defaults": defaults,
            "logging": ufw_logging,
            "ipv6_config": ipv6_cfg,
            "ipv6_kernel": ipv6_kernel,
        },
        "summary": {
            "active_rules": len(rules),
            "rules_with_hits": len(rules_with_hits),
            "zero_hit_rules": len(zero_hit_rules),
            "disabled_rules": len(disabled_rules),
            "stale_disabled_rules": len(stale_disabled),
            "inactive_rules": len(inactive_rules),
            "schedules": len(schedules),
            "stats_24h_buckets": len(stats_24h),
        },
        "findings": findings,
        "rules_with_hits": rules_with_hits,
        "zero_hit_rules": zero_hit_rules,
        "stale_disabled": stale_disabled,
        "blocklists": bl_summary,
        "exposure": {
            "unmatched_host_ports": exposed_host_ports[:25],
            "docker_nat_ports": docker_nat_ports[:25],
        },
        "recent_audits": recent_audits,
        "network": {
            "summary": net_topo.get("summary", {}),
            "forwarding": net_topo.get("forwarding", {}),
        },
        "archive": archive,
    }


def _safe_pdf_text(val: Any, max_len: int = 120) -> str:
    text = re.sub(r"\s+", " ", str(val or "")).strip()
    text = text.encode("latin-1", "replace").decode("latin-1")
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


class _CompliancePDF(FPDF):
    def __init__(self, app_version: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self._app_version = app_version
        self.set_margins(12, 12, 12)
        self.set_auto_page_break(auto=True, margin=15)
        self.alias_nb_pages()

    def footer(self) -> None:
        self.set_y(-11)
        self.set_font("Helvetica", "", 7.5)
        self.set_text_color(100, 116, 139)
        self.cell(0, 6, f"UFW Management v{self._app_version}  -  Audit & Compliance Report", align="L")
        self.set_x(12)
        self.cell(0, 6, f"Page {self.page_no()} / {{nb}}", align="R")


def _find_favicon_path() -> str | None:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    for rel in ("static/favicon.svg", "frontend/public/favicon.svg", "frontend/dist/favicon.svg"):
        candidate = os.path.join(base, rel)
        if os.path.isfile(candidate):
            return candidate
    return None


def _load_pdf_logo_bytes() -> bytes | None:
    """Load favicon.svg and flatten linearGradients so fpdf2 renders our exact logo."""
    path = _find_favicon_path()
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            svg = fh.read()
        svg = re.sub(r"<defs>.*?</defs>", "", svg, flags=re.S)
        svg = svg.replace("url(#shieldBg)", "#2563eb").replace("url(#shieldInner)", "#bae6fd")
        return svg.encode("utf-8")
    except OSError:
        return None


def render_compliance_pdf(snapshot: dict[str, Any], generated_by: str, app_version: str) -> bytes:
    """Render a branded Audit & Compliance PDF using fpdf2 data grids."""
    pdf = _CompliancePDF(app_version=app_version)
    pdf.add_page()

    # Slate Header Banner (~33% lighter slate: #68707c)
    pdf.set_fill_color(104, 112, 124)
    pdf.rect(0, 0, 210, 30, "F")
    logo_bytes = _load_pdf_logo_bytes()
    if logo_bytes:
        pdf.image(io.BytesIO(logo_bytes), x=12, y=7, w=16, h=16)

    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_xy(30, 6.5)
    pdf.cell(115, 7, "UFW Management")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(255, 255, 255)
    pdf.set_xy(30, 13.5)
    pdf.cell(115, 5, "(Uncomplicated Firewall)  -  Audit & Compliance Report")
    pdf.set_xy(30, 19)
    pdf.cell(115, 5, _safe_pdf_text(f"Version: v{app_version}    Host: {snapshot.get('hostname')}", 75))

    score = int(snapshot.get("posture_score", 0))
    grade = str(snapshot.get("posture_grade", ""))
    if score >= 85:
        pdf.set_fill_color(99, 193, 134)  # Muted Green (~33% lighter)
    elif score >= 60:
        pdf.set_fill_color(230, 164, 88)  # Muted Amber (~33% lighter)
    else:
        pdf.set_fill_color(232, 110, 110)  # Muted Red (~33% lighter)
    pdf.rect(154, 6.5, 44, 17, "F")
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_xy(154, 8)
    pdf.cell(44, 6.5, f"{score} / 100", align="C")
    pdf.set_font("Helvetica", "", 8)
    pdf.set_xy(154, 15.5)
    pdf.cell(44, 5, f"Posture: {grade}", align="C")

    pdf.set_text_color(30, 41, 59)
    pdf.set_fill_color(255, 255, 255)
    pdf.set_y(35)

    # Shared table styles (~33% lighter slate headers)
    th_style = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=(118, 128, 141), size_pt=8)
    kv_label_style = FontFace(emphasis="BOLD", color=(71, 85, 105), fill_color=(244, 247, 250), size_pt=8)
    cell_alt_style = FontFace(fill_color=(248, 250, 252))
    uptime_human = snapshot.get("uptime", {}).get("human", "unknown")

    # Metadata Grid
    pdf.set_font("Helvetica", "", 8)
    pdf.set_draw_color(203, 213, 225)
    with pdf.table(
        col_widths=(28, 65, 28, 65),
        line_height=5.2,
        padding=(1.5, 2),
        borders_layout="ALL",
    ) as table:
        r1 = table.row()
        r1.cell("Generated At", style=kv_label_style)
        r1.cell(_safe_pdf_text(snapshot.get("generated_at"), 45))
        r1.cell("Generated By", style=kv_label_style)
        r1.cell(_safe_pdf_text(generated_by, 40))
        r2 = table.row()
        r2.cell("Host Uptime", style=kv_label_style)
        r2.cell(_safe_pdf_text(uptime_human, 30))
        r2.cell("Stale Threshold", style=kv_label_style)
        r2.cell(f"{snapshot.get('stale_days')} days")
    pdf.ln(4)

    # Archive Integrity Alert Grid (if any previously generated reports went missing/tampered)
    archive = snapshot.get("archive", {})
    missing_items = archive.get("missing_or_tampered") or []
    if missing_items:
        alert_th = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=(208, 103, 103), size_pt=8.5)
        alert_bg = FontFace(color=(127, 29, 29), fill_color=(254, 236, 236), size_pt=8)
        pdf.set_draw_color(232, 110, 110)
        with pdf.table(
            col_widths=(24, 64, 58, 40),
            line_height=5,
            padding=(1.5, 2),
            borders_layout="ALL",
            first_row_as_headings=True,
        ) as table:
            hdr = table.row()
            hdr.cell("ALERT", style=alert_th)
            hdr.cell("Missing / Modified Report File", style=alert_th)
            hdr.cell("Originally Generated", style=alert_th)
            hdr.cell("Generated By", style=alert_th)
            for m in missing_items:
                row = table.row()
                row.cell(str(m.get("status") or "missing").upper(), style=alert_bg)
                row.cell(_safe_pdf_text(m.get("filename"), 45), style=alert_bg)
                row.cell(_safe_pdf_text(m.get("generated_at"), 35), style=alert_bg)
                row.cell(_safe_pdf_text(m.get("generated_by"), 30), style=alert_bg)
        pdf.set_draw_color(203, 213, 225)
        pdf.ln(4)

    def section_title(title: str) -> None:
        pdf.set_font("Helvetica", "B", 10.5)
        pdf.set_fill_color(226, 232, 240)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 7, f"  {title}", fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(30, 41, 59)

    # 1. Executive Summary & Host Posture Grid
    section_title("1. Executive Summary & Host Posture")
    ufw = snapshot.get("ufw", {})
    defs = ufw.get("defaults", {})
    sm = snapshot.get("summary", {})
    bl = snapshot.get("blocklists", {})
    with pdf.table(
        col_widths=(36, 57, 36, 57),
        line_height=5.2,
        padding=(1.5, 2),
        borders_layout="ALL",
    ) as table:
        r = table.row()
        r.cell("UFW Status", style=kv_label_style)
        r.cell(f"{str(ufw.get('status', 'unknown')).upper()} (v{ufw.get('version', '?')})")
        r.cell("Logging Level", style=kv_label_style)
        r.cell(str(ufw.get("logging", "off")))

        r = table.row()
        r.cell("Default Incoming", style=kv_label_style)
        r.cell(str(defs.get("incoming", "?")))
        r.cell("Default Out / Route", style=kv_label_style)
        r.cell(f"{defs.get('outgoing', '?')} / {defs.get('routed', '?')}")

        r = table.row()
        r.cell("IPv6 Config", style=kv_label_style)
        r.cell(f"{ufw.get('ipv6_config', '?')} (Kernel: {'On' if ufw.get('ipv6_kernel') else 'Off'})")
        r.cell("Active Rules", style=kv_label_style)
        r.cell(f"{sm.get('active_rules', 0)} ({sm.get('rules_with_hits', 0)} with hits, {sm.get('zero_hit_rules', 0)} with 0 hits)")

        r = table.row()
        r.cell("Disabled / Stale", style=kv_label_style)
        r.cell(f"{sm.get('disabled_rules', 0)} disabled ({sm.get('stale_disabled_rules', 0)} stale)")
        r.cell("Inactive / Schedules", style=kv_label_style)
        r.cell(f"{sm.get('inactive_rules', 0)} inactive / {sm.get('schedules', 0)} schedules")

        r = table.row()
        r.cell("Curated Blocklists", style=kv_label_style)
        r.cell(f"{bl.get('feed_count', 0)} feeds ({bl.get('total_entries', 0):,} CIDRs)")
        r.cell("Blocklist Rules / Hits", style=kv_label_style)
        r.cell(f"{bl.get('rule_count', 0)} rules / {bl.get('total_hits', 0):,} pkts")

        net_sum = (snapshot.get("network") or {}).get("summary") or {}
        net_fwd = (snapshot.get("network") or {}).get("forwarding") or {}
        r = table.row()
        r.cell("Network Topology", style=kv_label_style)
        r.cell(
            f"Uplink={net_sum.get('default_uplink') or 'none'}, LAN={net_sum.get('lan_count', 0)}, "
            f"VPN={net_sum.get('vpn_count', 0)}, Bridges={net_sum.get('docker_bridge_count', 0)}"
        )
        r.cell("IP Forwarding", style=kv_label_style)
        r.cell(f"IPv4={'On' if net_fwd.get('ipv4') else 'Off'} / IPv6={'On' if net_fwd.get('ipv6') else 'Off'}")
    pdf.set_font("Helvetica", "I", 7.5)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(0, 5, f"Note: Host uptime is {uptime_human}. Kernel iptables hit counters reset on firewall reload or host reboot.", new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(30, 41, 59)
    pdf.ln(3)

    # 2. Security & Best-Practice Findings Grid
    section_title("2. Security & Best-Practice Findings")
    findings = snapshot.get("findings") or []
    if not findings:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 6, "No security posture issues detected.", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(
            col_widths=(22, 54, 110),
            line_height=5,
            padding=(1.5, 2),
            borders_layout="ALL",
            first_row_as_headings=True,
        ) as table:
            hdr = table.row()
            hdr.cell("Severity", style=th_style)
            hdr.cell("Finding", style=th_style)
            hdr.cell("Recommendation / Detail", style=th_style)
            for idx, f in enumerate(findings):
                row = table.row()
                st = cell_alt_style if idx % 2 == 1 else None
                row.cell(str(f.get("severity") or "").upper(), style=st)
                row.cell(_safe_pdf_text(f.get("title"), 80), style=st)
                row.cell(_safe_pdf_text(f.get("detail"), 240), style=st)
    pdf.ln(4)

    # 3. Rule Usage & 0-Hit Analysis Grid
    section_title("3. Active Rules - Hit & 0-Hit Analysis (Since Last Reload / Boot)")
    all_usage_rules = (snapshot.get("rules_with_hits") or []) + (snapshot.get("zero_hit_rules") or [])
    if not all_usage_rules:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 6, "No active UFW rules configured.", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(
            col_widths=(12, 34, 28, 36, 22, 54),
            line_height=4.8,
            padding=(1.3, 1.8),
            borders_layout="ALL",
            first_row_as_headings=True,
        ) as table:
            hdr = table.row()
            hdr.cell("#", style=th_style)
            hdr.cell("To / Port", style=th_style)
            hdr.cell("Action", style=th_style)
            hdr.cell("From", style=th_style)
            hdr.cell("Hits", style=th_style)
            hdr.cell("Comment", style=th_style)
            for idx, r in enumerate(all_usage_rules):
                row = table.row()
                st = cell_alt_style if idx % 2 == 1 else None
                row.cell(str(r.get("id") or "-"), style=st)
                row.cell(_safe_pdf_text(r.get("to"), 36), style=st)
                row.cell(_safe_pdf_text(r.get("action"), 24), style=st)
                row.cell(_safe_pdf_text(r.get("from"), 36), style=st)
                row.cell(f"{int(r.get('packets', 0)):,}", style=st)
                row.cell(_safe_pdf_text(r.get("comment") or "-", 60), style=st)
    pdf.ln(4)

    # 4. Stale Disabled Rules & Network Exposure Grids
    section_title(f"4. Stale Disabled Rules (>= {snapshot.get('stale_days')}d) & Network Exposure")
    stale = snapshot.get("stale_disabled") or []
    if stale:
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(
            col_widths=(50, 32, 64, 40),
            line_height=4.8,
            padding=(1.3, 1.8),
            borders_layout="ALL",
            first_row_as_headings=True,
        ) as table:
            hdr = table.row()
            hdr.cell("Stale Disabled Target", style=th_style)
            hdr.cell("Action", style=th_style)
            hdr.cell("From", style=th_style)
            hdr.cell("Disabled Age", style=th_style)
            for idx, sr in enumerate(stale):
                row = table.row()
                st = cell_alt_style if idx % 2 == 1 else None
                row.cell(_safe_pdf_text(sr.get("to"), 45), style=st)
                row.cell(_safe_pdf_text(sr.get("action"), 28), style=st)
                row.cell(_safe_pdf_text(sr.get("from"), 55), style=st)
                row.cell(f"{sr.get('age_days')} days", style=st)
        pdf.ln(3)
    else:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 6, f"No stale disabled rules (>= {snapshot.get('stale_days')} days).", new_x="LMARGIN", new_y="NEXT")

    exp = snapshot.get("exposure") or {}
    unmatched = exp.get("unmatched_host_ports") or []
    docker_ports = exp.get("docker_nat_ports") or []
    combined_exp = [
        ("Host Listening", f"{p.get('address')}:{p.get('port')}/{p.get('proto')}", p.get("process") or "unknown", "No explicit UFW rule (default policy applies)")
        for p in unmatched
    ] + [
        ("Docker NAT", f"{p.get('address')}:{p.get('port')}/{p.get('proto')}", p.get("process") or "docker-proxy", "Bypasses UFW input chain via Docker PREROUTING")
        for p in docker_ports
    ]
    if combined_exp:
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(
            col_widths=(32, 46, 38, 70),
            line_height=4.8,
            padding=(1.3, 1.8),
            borders_layout="ALL",
            first_row_as_headings=True,
        ) as table:
            hdr = table.row()
            hdr.cell("Exposure Type", style=th_style)
            hdr.cell("Address : Port / Proto", style=th_style)
            hdr.cell("Process", style=th_style)
            hdr.cell("Note", style=th_style)
            for idx, (etype, addr, proc, note) in enumerate(combined_exp):
                row = table.row()
                st = cell_alt_style if idx % 2 == 1 else None
                row.cell(etype, style=st)
                row.cell(_safe_pdf_text(addr, 40), style=st)
                row.cell(_safe_pdf_text(proc, 35), style=st)
                row.cell(_safe_pdf_text(note, 80), style=st)
    else:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 6, "No unmatched listening host ports or Docker NAT exposures detected.", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # 5. Recent Administrative Audit Activity Grid
    section_title("5. Recent Administrative Audit Activity")
    audits = snapshot.get("recent_audits") or []
    if not audits:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 6, "No recent audit log entries.", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(
            col_widths=(42, 26, 44, 74),
            line_height=4.8,
            padding=(1.3, 1.8),
            borders_layout="ALL",
            first_row_as_headings=True,
        ) as table:
            hdr = table.row()
            hdr.cell("Timestamp", style=th_style)
            hdr.cell("User", style=th_style)
            hdr.cell("Action", style=th_style)
            hdr.cell("Details", style=th_style)
            for idx, a in enumerate(audits[:15]):
                row = table.row()
                st = cell_alt_style if idx % 2 == 1 else None
                row.cell(_safe_pdf_text(a.get("ts"), 32), style=st)
                row.cell(_safe_pdf_text(a.get("user"), 24), style=st)
                row.cell(_safe_pdf_text(a.get("action"), 38), style=st)
                row.cell(_safe_pdf_text(a.get("details"), 120), style=st)

    return bytes(pdf.output())


async def generate_and_archive_report(
    *,
    generated_by: str,
    app_version: str,
    stale_days: int = 30,
) -> dict[str, Any]:
    """Generate a PDF report, persist it under /app/data/reports/, and record SHA-256 in SQLite."""
    snapshot = await build_compliance_snapshot(stale_days=stale_days)
    pdf_bytes = render_compliance_pdf(snapshot, generated_by=generated_by, app_version=app_version)

    rdir = _reports_dir()
    os.makedirs(rdir, exist_ok=True)
    report_id = uuid.uuid4().hex[:12]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"compliance-{stamp}-{report_id[:6]}.pdf"
    fpath = os.path.join(rdir, filename)

    fd, tmp_path = tempfile.mkstemp(prefix=".comp-", suffix=".pdf.tmp", dir=rdir)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(pdf_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, fpath)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    record = {
        "id": report_id,
        "filename": filename,
        "generated_at": snapshot["generated_at"],
        "generated_by": generated_by,
        "posture_score": snapshot["posture_score"],
        "stale_days": stale_days,
        "uptime_seconds": snapshot["uptime"]["seconds"],
        "uptime_human": snapshot["uptime"]["human"],
        "sha256": sha256,
        "size_bytes": len(pdf_bytes),
    }
    database_service.insert_compliance_report(record)
    database_service.log_action(
        generated_by,
        "GENERATE_COMPLIANCE_REPORT",
        f"{filename} (score={record['posture_score']}, uptime={record['uptime_human']})",
    )
    return {**record, "status": "available"}
