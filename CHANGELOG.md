# Changelog

## 2.11.0

### Added
- **OIDC / SSO Authentication (No Auto-Provisioning):**
  - Added `PyJWT[crypto]==2.15.0`, `backend/services/oidc_service.py` (OIDC Discovery, PKCE `S256`, `state`/`nonce`, JWKS ID-token verification), and `/api/auth/oidc/config`, `/api/auth/oidc/login`, `/api/auth/oidc/callback` (`auth_router.py`), configured via `UFW_GUI_OIDC_*` Compose environment variables.
  - Added `auth_type` (`local` | `oidc`) to the `users` table (`filesystem_service.py`) and `/api/users` endpoints (`admin_router.py`), with strict separation (OIDC users cannot sign in with or change a local password; local users cannot sign in via OIDC; unprovisioned OIDC users are rejected).
  - Updated `LoginForm.tsx` (shows **Sign in with \<provider\>** when OIDC is enabled), `SettingsPanel.tsx` (**Auth Type** `Local` / `OIDC` badge in the **Users** grid), `UserModal.tsx` (**Auth Type** selector hiding password fields for OIDC users), and `App.tsx` (hides **Change Password** for OIDC users and handles OIDC callback tokens/errors).

## 2.10.0

### Added
- **Network Topology & UFW Helper (`Network` menu view):**
  - Added `backend/services/network_service.py` and `GET /api/network` + `POST /api/network/refresh` (`ports_router.py`), classifying host interfaces (`WAN`, `LAN`, `WiFi`, `VPN`, `Docker Bridge`, `Container veth`, `Loopback`), reading kernel IPv4/IPv6 forwarding state, and correlating Docker networks & containers (including published Docker NAT ports).
  - Added `NetworkPanel.tsx` after **Connections** (`Admin` & `SuperAdmin`) with a 3-zone visual topology diagram (**Internal & Containers** ↔ **Host (UFW Enforcement)** ↔ **LAN, WiFi & WAN**), traffic path correlations, UFW interface/CIDR click-to-copy helpers, and filterable **Host Interfaces** / **Docker Networks** grids.
  - Integrated **Network Topology** & **IP Forwarding** summary into the **Compliance** snapshot and Section 1 of the PDF report (`compliance_service.py`).

## 2.9.2

### Added
- **Raw UFW Read-Only Terminal (`Raw` menu view):**
  - Added `GET /api/ufw/raw-presets` and `POST /api/ufw/raw` (`ufw_router.py`) backed by a strict read-only allowlist (`status verbose`, `status numbered`, `show raw`, `show added`, `show listening`, `show builtins`, `show before-rules`, `show user-rules`, `show after-rules`, `show logging-rules`, `app list`, `--version`).
  - Added `RawUfwPanel.tsx` at the end of the navigation menu (`App.tsx`) for `Admin` and `SuperAdmin` users, featuring auto-run `ufw status verbose` on open, preset quick-buttons, **Run** / **Copy** / **Clear** controls, and a dark monospace terminal output pane.

## 2.9.1

### Changed
- **PDF Report & UI Consistency Polish:**
  - Updated Compliance PDF (`compliance_service.py`) and Email alerts (`notification_service.py`) to embed the app's `favicon.svg` logo, lightened the PDF slate/status palette by ~33%, and converted report sections into full-width `fpdf2` bordered data grids.
  - Added muted status CSS tokens (`--status-ok`, `--status-warn`, `--status-danger`, `--status-muted`), shared `.badge-*` classes, `.btn-mini-primary`, `.btn-danger`, `.modal-card--sm/md/wide`, and global `input[type="checkbox"] { width: auto; }` in `App.css`.
  - Unified non-SuperAdmin `Read-only` header badges across **Aliases**, **Blocklists**, and **Blocklist** rules, added **Filter / Reset** toolbars to all 4 **Compliance** tabs (`CompliancePanel.tsx`), extracted `ScheduleWindowEditor.tsx` and `utils/format.ts`, and standardized `useToast()` + `apiJson()` error handling.

## 2.9.0

### Added
- **Audit & Compliance Reporting (PDF, `SuperAdmin` only):**
  - Added `fpdf2==2.8.2`, `backend/services/compliance_service.py`, `backend/routers/compliance_router.py` (`/api/compliance/report`, `/api/compliance/reports`, `/api/compliance/reports/generate`, `/download`, `DELETE`), and the `compliance_reports` SQLite table (`database_service.py`).
  - Evaluates live security posture (`0–100` score + CIS/best-practice findings), **Host Uptime** (`/proc/uptime`, annotating counter resets on reload/reboot), active vs. `0`-hit rule usage, stale disabled rules (`7 / 30 / 90` days), Curated Blocklists health, listening port & Docker NAT exposure, and recent audit activity.
  - Archives generated PDFs under `/app/data/reports/` with SHA-256 verification and flags any unexpectedly missing or modified historical reports in both the **Compliance** UI (`CompliancePanel.tsx`) and newly generated PDFs.

## 2.8.0

### Added
- **Curated Blocklists (`ipset`-backed Threat Feeds & Rules):**
  - Added `ipset` to the runtime image (`Dockerfile`), `backend/services/blocklists_service.py` (`/app/data/blocklists.json`), `backend/routers/blocklists_router.py` (`/api/blocklists/*`), and a 15-minute `blocklist_sync` background task (`main.py`).
  - Built-in feed presets (**Spamhaus DROP**, **Spamhaus EDROP**, **FireHOL Level 1**, **Emerging Threats Compromised IPs**, **Tor Exit Nodes**, **IPdeny Country GeoIP**) plus **Custom URL** feeds with `Manual` / `6h` / `24h` refresh intervals, strict IP/CIDR validation, default RFC1918/LAN/loopback protection (`protect_lan`), atomic `ipset restore`/`swap`, and managed `ufw-gui-bl-in` / `ufw-gui-bl-out` / `ufw-gui-bl-fwd` chains.
  - Added the **Blocklists** management view (`BlocklistsPanel.tsx`) and reorganized the **Rules** screen (`RulesTable.tsx`) into 5 scrollable tabs (**Rules**, **Disabled**, **Inactive**, **Blocklist**, **Schedules**) with per-tab **Filter** / **Reset** toolbars, inline **Schedule Window** creation in **Add / Edit Blocklist Rule**, `[blocklist:<name>]` badges, hit counters, schedule clock integration, enable/disable toggles, and delete confirmations.

## 2.7.0

### Added
- **Multi-Channel Alerts via Apprise (`Telegram`, `ntfy`, `Slack`, `Discord`, `Email (SMTP)`, `Generic Webhook`, `Custom Apprise URL`):**
  - Added `apprise==1.9.2` and `backend/services/notification_service.py` with `/app/data/notification_channels.json` persistence, automatic migration of legacy Telegram settings, secret masking, and per-event (`Audit` / `Intrusion`) fan-out across multiple simultaneous channels.
  - Added `/api/notifications/channels` CRUD + `/test` + `/test-draft` endpoints (`admin_router.py`) and replaced the standalone **Telegram** card in **Settings** (`SettingsPanel.tsx`, `NotificationChannelModal.tsx`) with a **Notification Channels** manager.
- **Time-Based Rule Schedules:**
  - Added `backend/services/schedules_service.py` (`/app/data/rule_schedules.json`), `backend/routers/schedules_router.py` (`/api/schedules`), and a 30-second `rule_scheduler` background task (`main.py`) supporting weekly recurring windows (including overnight windows) and optional one-shot expiry timestamps.
  - Added inline **Attach Schedule Window (optional)** controls in `RuleModal.tsx` and a **Rule Schedules** management table below **Disabled Rules** in `RulesTable.tsx`.

## 2.6.5

### Added
- **Per-Connection Traffic Counters (`Connections`):**
  - Added a **`Counters: Off / On`** toggle in **Connections** (`ConnectionsPanel.tsx`, `App.tsx`) that switches `/api/connections` & `/api/connections/refresh` (`?counters=true`) to a **5-second** cache TTL when enabled (10s when off).
  - Added a sortable **Traffic** column (`↓ <bytes_in> / ↑ <bytes_out>` with packet counts in the hover tooltip) to both **Host Connections** and **Docker-Proxy** tabs.
  - Implemented hybrid counter collection in `backend/services/port_scanner_service.py`: uses `/proc/net/nf_conntrack` `packets`/`bytes` (TCP & UDP) when `net.netfilter.nf_conntrack_acct=1` is enabled on the host, and falls back to `ss -tupni` (`bytes_received` / `bytes_acked` / `segs_in` / `segs_out`) for Host TCP connections when `acct=0`, showing a host `sysctl` tip on **Docker-Proxy** when `nf_conntrack_acct=0`.

## 2.6.3

### Fixed
- **Rules Hit Counter Auto-Refresh (`RulesTable.tsx`, `Dashboard.tsx`, `App.tsx`):** Added a dedicated 5-second `setInterval` (and `visibilitychange` listener) inside `RulesTable` to refresh `/api/rules/hits` whenever `Hits: On` is active and global auto-refresh is not paused (`!pollingPaused`).

## 2.6.2

### Changed
- **Branding & Disabled Rules UI (`LoginForm.tsx`, `App.tsx`, `RulesTable.tsx`):**
  - Added `(Uncomplicated Firewall)` in small muted print below **UFW Management** on both the Login screen and the top banner.
  - Matched the **Enable** button height and styling in the **Disabled Rules** grid (`btn-mini-edit`) to the **Delete** button (`btn-mini-ban`).

### Fixed
- **Disabled Rules Display (`RulesTable.tsx`):** Fixed the **Disabled Rules** table to read top-level summary fields (`to`, `action`, `from`, `interface`, `comment`) with `dr.rule` fallbacks so disabled rule ports, actions, sources, interfaces, and comments appear properly.

## 2.6.1

### Changed
- **Rules Grid & Bulk Selection Polish (`RulesTable.tsx`, `App.css`):**
  - Moved the per-row **Disable** button before **Edit** and added `.btn-mini-slate` so its height, padding, and typography match **Edit** and **Delete**.
  - Shortened bulk action bar and confirmation modal labels from **Export Selected / Disable Selected / Delete Selected** to **Export / Disable / Delete**.
  - Disabled **Import**, **Export**, **Hits** (also automatically turning **Hits: Off**), **Quick Ban IP / Deny**, **Add**, **Filter rules...**, **Reset**, drag-and-drop reordering, and per-row **Disable / Edit / Delete** actions whenever rows are selected.
  - Hid the selection checkbox column whenever a filter is active.

## 2.6.0

### Added
- **Enable/Disable Rule Toggle & Disabled Rules:**
  - Added `/app/data/disabled_rules.json` atomic persistence (`backend/services/disabled_rules_service.py`) and `GET /api/rules/disabled`, `POST /api/rule/{rule_id}/disable`, `POST /api/rules/disabled/{disabled_id}/enable`, and `DELETE /api/rules/disabled/{disabled_id}` endpoints.
  - Added per-row **Disable** action (with SSH/Web UI lockout guardrail checks and `If-Match` concurrency protection) and a separate **Disabled Rules** table below the active **Rules** table.
  - Added **Hash-aware Re-enable**: re-enabling inserts the rule back at its `original_position` when `rules_hash` matches, or returns `409 Conflict` (`position_changed`) and prompts the user to confirm appending to the bottom when active rules changed.
- **Multi-Select Bulk Actions:**
  - Added row selection checkboxes and a **Select All** header checkbox on **Rules** with a bulk action bar for **Export Selected**, **Disable Selected**, and **Delete Selected** (`POST /api/rules/bulk-disable`, `POST /api/rules/bulk-delete` with `If-Match` and `getBulkRemoveLockoutWarnings` lockout guardrails).
- **Export / Import Disabled Rules:**
  - `GET /api/rules/export` and UI **Export** now include `disabled_rules` alongside active `rules`; `POST /api/rules/import` (`If-Match` protected) replaces both active UFW rules and `disabled_rules.json`.

## 2.5.1

### Added
- **Alias Edit, Save & Sync, and Delete Tag Cleanup:**
  - Enabled the inline **`IP | Alias`** toggle in **Edit** mode (`PUT /api/rule/{rule_id}` + `parseRuleToForm`), with explicit **`[src-alias:<name>]`** and **`[dst-alias:<name>]`** tags so both Source and Destination aliases sync accurately.
  - Added immediate live comment preview and `readOnly` comment locking as soon as an alias is selected in `RuleModal`.
  - Added a **Sync Affected UFW Rules?** confirmation modal (`Save & Sync Rules` / `Save Only`) when editing an alias referenced by existing rules.
  - Deleting an alias (`DELETE /api/aliases/{name}`) now strips `[src-alias:...]` / `[dst-alias:...]` / `[alias:...]` brackets while keeping the plain alias name in the UFW rule comment.

### Changed
- **Branding & Badge Sizing:** Renamed product display title from **UFW Administration** to **UFW Management**, aligned the `IP | Alias` toggle baseline in `RuleModal`, increased `[src-alias:...]` / `[dst-alias:...]` pill size in **Rules** (`0.95em`), and adjusted table `.badge` size (`0.75em`) for `Bypasses UFW (Docker NAT)` and `OUT` pills.

## 2.5.0

### Added
- **IP/CIDR Aliases (Phase 1):**
  - Added `/app/data/aliases.json` persistence, validation, and `/api/aliases` CRUD + `POST /api/aliases/{name}/sync` endpoints (`backend/services/aliases_service.py`, `backend/routers/aliases_router.py`).
  - Added a dedicated **Aliases** menu view (`AliasesPanel.tsx`) with entry previews, referencing UFW rule counts, **Sync Rules**, and **Delete** confirmation.
  - Added an inline **`IP | Alias`** toggle on **Source** and **Destination** in **Add Rule** (`RuleModal.tsx`) that expands into UFW rules tagged with `[alias:<name>]`, locks the comment field on edit to preserve sync tracking, and badges `[alias:<name>]` tags in **Rules**.
- **Listening & Connections Polish:**
  - Marked `(loopback)` listening ports with a blue **`Loopback (N/A)`** pill and hid **Add Rule**; sorted **Listening → Firewall** by displayed group/ID (`Explicit Rules` → `Bypasses UFW (Docker NAT)` → `Loopback (N/A)` → `Default`).
  - Added `IN` / `OUT` **Direction** badges on **Connections → Docker-Proxy**, numeric **UFW Rule** sorting on **Host Connections**, and `"Loading ..."` empty-state messages while scanning.

## 2.4.4

### Added
- **Sortable Docker-Proxy Columns:** Made all data columns (**Proto**, **State**, **Remote Client**, **Host Published**, **Container Target**, **Container**) in **Connections → Docker-Proxy** click-toggle sortable with numeric port sorting.
- **Default Policy & Docker NAT Badges:**
  - **Connections → Host Connections:** Unmatched connections now display **`Default: ALLOW`** / **`Default: DENY`** / **`Default: REJECT`** based on UFW's default incoming/outgoing policy instead of `"No rule"`.
  - **Listening:** `docker-proxy` listening ports now display **`Bypasses UFW (Docker NAT)`** and hide **Add Rule**, while other unmatched listening ports display **`Default: DENY/ALLOW/REJECT`** alongside **Add Rule**.

## 2.4.3

### Added
- **Connection Direction (`IN` / `OUT`):** Inferred connection direction on **Active Connections** by cross-referencing `(proto, local_port)` against cached listening sockets, adding a sortable/filterable **Direction** column (`IN` / `OUT` badges).
- **Docker-Proxy / NAT Connections Tab:** Split **Connections** into **Host Connections** and **Docker-Proxy** tabs (matching **Logs** styling), reading `/proc/net/nf_conntrack` + `/var/run/docker.sock` to show live DNAT'd client-to-container flows that bypass `ufw-user-input`.

### Changed
- **Login Screen:** Removed the redundant `"Login"` subtitle above the username/password fields while keeping the `Login` submit button.

## 2.4.2

### Added
- **UFW Rule Matching on Active Connections:** Enriched `GET /api/connections` and `POST /api/connections/refresh` with `matched_rules` and `match_status` (matching `local_port` against inbound/non-`OUT` rules and `peer_port` against `OUT` rules), displaying sortable **UFW Rule** badges, row tinting, and a read-only **Rule Details** modal in **Connections**.
- **Version Badge on Login Screen:** Added the `v2.4.2` badge next to the title on the login card matching the post-login header styling.

## 2.4.1

### Added
- **Subprocess Breakdown & Pre-Seeded Routes in `/metrics`:** Pre-populated all registered `/api/*` routes and background tasks at `0` calls on startup/reset, added a **Subprocesses** table (`ufw`, `iptables`, `ip6tables`, `ss`, `dmesg`, container CLIs) showing call counts and elapsed time, and wired `/metrics` to auto-refresh with the global **`⏸ / ▶`** header toggle.
- **SuperAdmin Shield-Logo Shortcut:** Clicking the Shield logo in the header opens `/metrics` in a new tab for `SuperAdmin` users.
- **Connections Filter Reset:** Added the standard **Reset** button next to the filter input on **Active Connections** and **Metrics**.

### Fixed
- **Header & Polling Stability:** Moved the global auto-refresh toggle (`⏸ / ▶`) next to the hamburger menu, memoized `authHeaders` to stop `Hits: On` button flickering, guarded `fetchData` against overlapping 5-second polls, and preserved last good table data on transient API errors.
- **Screenshot Script:** Fixed `scripts/capture_screenshots.py` to target `button.hamburger-btn[aria-label='Menu']` and wait for the **Rules** view before capturing `ufw-web-2.png`.

## 2.4.0

### Added
- **Per-Rule Hit Counters (`Rules`):** Added an on-screen **Show Hits** toggle (OFF by default to avoid extra polling overhead) backed by `GET /api/rules/hits`, parsing live `iptables` / `ip6tables` packet and byte counters per rule.
- **Active Connections (`Connections`):** Added a dedicated **Connections** menu view (`GET /api/connections`, `POST /api/connections/refresh`) with a 10-second cache TTL, on-screen **Auto: On / Paused** toggle, sortable columns, and container PID resolution (`ss -tupn`).
- **IPv6 Verification & Diagnostics:** Extended `/api/diagnostics` and **Dashboard** to inspect `/etc/default/ufw` (`IPV6=yes|no`), `/proc/net/if_inet6`, and `ip6tables` availability (warning when `IPV6=yes` conflicts with a disabled kernel IPv6 stack), plus added IPv6 unit tests and `scripts/test_ipv6_isolated.sh`.

## 2.3.1

### Added
- **Background Task Performance Metrics:** Instrumented `start_log_parser` (`BG_TASK log_parser`) and `start_intrusion_monitor` (`BG_TASK intrusion_monitor`) with `track_background_task` so their execution frequency, elapsed latency, CPU usage, and I/O read/write bytes appear in `/api/admin/metrics` and the `/metrics` UI when `UFW_GUI_ENABLE_METRICS=true`.

## 2.3.0

### Added
- **Pre-Apply Lockout Guardrails:** Confirmation modals in **Configure** and **Rules** now warn before enabling UFW, setting default incoming policy to `Deny`/`Reject`, or deleting the last incoming `ALLOW` rule covering SSH (`22` / `OpenSSH`) or the active Web UI port.
- **Optimistic Concurrency Control (`rules_hash` / `If-Match`):** `GET /api/rules` returns a canonical SHA-256 `rules_hash`, and positional rule mutations (`Edit`, `Delete`, `Move`, `Import`) verify `If-Match` under the mutation lock, returning `409 Conflict` and refreshing the table if rules changed on the server.
- **Non-Blocking Toast Notifications:** Replaced blocking browser `alert()` popups with accessible auto-dismissing toast notifications across API actions and rule imports (while keeping inline validation errors on login/setup/modals).
- **Live / Paused Polling Toggle:** Added a **Live / Paused** indicator next to the version badge in the header (blue when **Live**) and `visibilitychange` handling so background 5-second polling pauses automatically when the browser tab is hidden.
- **API Performance Metrics (`SuperAdmin` Only):** Added an env-gated (`UFW_GUI_ENABLE_METRICS=true`) in-memory metrics collector tracking per-endpoint call counts, RPM (`1m` / `5m`), elapsed latency (`avg` / `p95` / `max`), Self CPU vs. Child Subprocess CPU, Linux `/proc/self/io` read/write bytes, and error counts, exposed via `GET /api/admin/metrics`, `POST /api/admin/metrics/reset`, and the hidden `/metrics` UI route.

### Removed
- Removed the legacy `503` `/api/reload/test`, `/api/reload/confirm`, and `perform_rollback()` stubs (retaining `GET /api/reload/status` for `manual_recovery_required` checks).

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
