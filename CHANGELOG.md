# Changelog

## 2.2.0

### Added
- **Dashboard:** Live UFW status, host/network summary, active rules count, log source status, and hourly blocked-traffic chart.
- **Configure** (`SuperAdmin` only): **Firewall Control** (`Enable`/`Disable`/`Reset`), **Default Policies** (`Incoming`, `Outgoing`, `Routed` with confirmation and reset indicators), and **Firewall Logging** (`Off`–`Full`).
- **Rules:**
  - Rules table with **Import** (`SuperAdmin` only) / **Export** (`ufw-rules.json`), **Quick Ban IP**, **Interface** column, case-insensitive filtering, drag-and-drop rule reordering, and **Delete** confirmation.
  - Full UFW rule support in **Add/Edit Rule**: **Action** (`Allow`/`Deny`/`Reject`/`Limit`), **Direction** (`Incoming`/`Outgoing`/`Routed`), **Service** (UFW application profiles or **Custom**), **Protocol**, **Source IP/Port**, **Destination IP/Port**, **Interface** / **In Interface** & **Out Interface** (host `/sys/class/net` discovery and `Custom...`), **Per-Rule Logging** (`log` / `log-all`), and **Comments**.
- **Logs** (`Admin` & `SuperAdmin`):
  - **Firewall** log viewer (`rsyslog` or `dmesg`) with **Events** filter (`Blocks & Rejects`, `Allow & Audit`, `All`), text filtering, and **Ban IP**.
  - **Audit** log viewer with full date/time timestamps and text filtering.
- **Listening** (`Admin` & `SuperAdmin`):
  - Cached `ss -tulpn` and container runtime (`Docker`, `Podman`, `nerdctl`, `crictl`) socket scanner with on-demand **Rescan**, automatic cache invalidation on firewall changes, and sortable columns.
  - Row highlighting for matching UFW rules, clickable rule badges opening a read-only **Rule Details** modal, and a pre-filled **Add Rule** action on unmatched ports.
- **Settings & User Administration** (`SuperAdmin` only):
  - **Users** table with **Role** (`Admin` / `SuperAdmin`), **Add/Edit** modal with password confirmation and last-`SuperAdmin` protection, **Delete** confirmation, **Confirm Password** on onboarding, and self-service **Change Password** modal for all authenticated users.
  - Telegram alert configuration for **Audit** events and **Intrusion** spike alerts.
- **Security & UI:**
  - English interface (`i18n` helper).
  - JWT + `bcrypt` authentication, read-only UFW integration diagnostics (`NET_ADMIN`, binaries, configuration mounts), and manual-recovery guardrails.
  - Self-hosted **Geist Sans** typography, blueish shield branding, hamburger navigation menu, and viewport-scaled tables.
