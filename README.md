> **ℹ️ NOTE: Automated tests cover IPv4 and IPv6 rule parsing, validation, and diagnostics, and `scripts/test_ipv6_isolated.sh` verifies IPv6 UFW startup (`IPV6=yes`) in an isolated container; production dual-stack IPv6 traffic environments remain less tested than IPv4. Use at your own risk.**

# <img src="frontend/public/favicon.svg" alt="UFW Management" width="32" height="32" align="absmiddle"> UFW Management (Docker Edition)
*Modern, secure, and aesthetic network security management for Linux via Docker.*

[![Latest Release](https://img.shields.io/github/v/release/diepeterpan/ufw-web)](https://github.com/diepeterpan/ufw-web/releases/latest)
[![License](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/diepeterpan/ufw-web)](https://hub.docker.com/r/diepeterpan/ufw-web)

**UFW Management** is a powerful web interface for managing the `UFW` system firewall. The project is designed for those who value visual control and convenience without compromising on security.

---

<p align="center">
  <img src="docs/screenshots/ufw-web-1.png" alt="UFW Management Dashboard" width="800">
  <br><br>
  <img src="docs/screenshots/ufw-web-2.png" alt="UFW Management Analytics" width="800">
</p>

---

## 🚀 Key Features

### 🛠 Rule Management
- **Full Rule Control:** Add, edit, delete, and reorder (`↑`/`↓`) `Incoming`, `Outgoing`, and `Routed` (`ufw route`) rules with application profiles, `Source`/`Destination` IP & port, interface binding (`in on` / `out on`), per-rule logging (`log` / `log-all`), and comments.
- **Curated Blocklists (`ipset`):** Subscribe to built-in threat feeds (Spamhaus DROP/EDROP, FireHOL L1, Emerging Threats, Tor Exits, IPdeny Country GeoIP) or custom IP/CIDR URLs in the **Blocklists** view, with automatic atomic `ipset` swaps, LAN/loopback protection, and scheduled **Blocklist Rules** with live hit counters.
- **Quick Actions & Portability:** One-click **Quick Ban IP** (`Deny`), JSON **Export**, and **Import** (`SuperAdmin` only).
- **Immediate Apply:** Rule operations apply immediately without automatic rollback.

### 🔍 Analytics & Monitoring
- **Firewall Logs:** Real-time monitoring of `[UFW BLOCK]`, `[UFW REJECT]`, `[UFW ALLOW]`, and `[UFW AUDIT]` entries with event filtering and one-click IP banning.
- **Attack Stats:** Attack activity graphs for the last 24 hours (Recharts).

### <img src="frontend/public/favicon.svg" alt="" width="20" height="20" align="absmiddle"> Security & Reliability
- **Role-Based Access:** `Admin` (rules & logs) and `SuperAdmin` (firewall control, defaults, logging level, import, users, and notifications), plus self-service password changes.
- **Audit Logs:** Detailed user action logs.
- **Multi-Channel Alerts (Apprise):** Instant notifications of rule changes, scheduled transitions, and intrusion spikes across **Telegram**, **ntfy**, **Slack**, **Discord**, **Email (SMTP)**, **Generic Webhooks**, or any **Custom Apprise URL**.

### ⚠️ Firewall Recovery Behavior
- The 60-second test mode and automatic rollback endpoints (`/api/reload/test` and `/api/reload/confirm`) have been removed.
- Recovery state has two modes: no marker means `immediate_apply` (not a claim that the current firewall is known-good); any existing, unreadable, corrupt, dangling-link, or uninspectable marker means `manual_recovery_required` and firewall mutations return HTTP 503.
- The persistent `/app/data` directory and initialized `stats.db` must already exist. Startup validates the existing schema and database integrity but never creates or repairs a database. If ASGI lifespan is disabled, the first HTTP request performs the same validation before serving any endpoint. For a brand-new install only, provision an empty `data/` directory with the explicit one-time `python -m backend.initialize_storage` command below. The bootstrap command refuses any non-empty directory or existing database. If an existing install is missing or has a damaged database, stop and restore/inspect persistent storage—do not bootstrap a replacement.
- If the first storage validation fails, this process continues to reject requests even if a database later appears. An operator must inspect and restore the correct persistent storage, then restart the app; it will not silently trust a replacement during the failed process lifetime.
- `/app/data` must not be group/world writable. Its host owner and mount path are trusted; do not unmount, replace, or swap the data directory while the app is running. Startup refuses missing/unsafe storage, and API requests fail closed instead of recreating it or mistaking lost recovery state for absence.
- Startup validates persistent storage and checks whether a marker exists. It does not parse, rewrite, confirm, delete, or restore the marker. The app owns no test timer or rollback worker. It does not assume `/etc/ufw` or an existing snapshot is healthy.
- `/api/health` returns HTTP 503 when startup-bound storage is missing, replaced, invalid, or corrupt; it never recreates the database. HTTP 200 means storage is validated and the API can serve the UI, not that firewall mutations are ready. Check authenticated `/api/reload/status` for the mutation gate: `manual_recovery_required` blocks changes, while `immediate_apply` only means no unresolved marker was detected—not that the live firewall is known-good.
- Application snapshot creation and restore endpoints return HTTP 503. Existing snapshot data, including `test_rollback_config`, is not modified or cleared. The API lists non-reserved snapshots; inspect legacy backup files out of band.
- All rule changes apply immediately without an application-created pre-change snapshot or automatic rollback. A connectivity loss will not trigger a restore.
- Current app instances serialize recovery-marker inspections and firewall mutations with an inter-process lock. Database and marker checks use descriptors anchored to the locked storage directory, whose inode is revalidated before firewall command launch. A cancelled request waits for its in-flight worker operation before releasing the lock; the lock descriptor is inherited by the direct firewall subprocess so it remains held if the app exits while that subprocess is still running. The trusted host must not replace/unmount the storage mount while the app is running. Older app versions and out-of-band firewall tools do not share this lock; stop all old instances before deploying.
- A hung UFW command intentionally keeps the mutation lock until the subprocess exits; the application will not release it just because an HTTP request was cancelled. If the lock remains unavailable, inspect the process and live firewall state manually before taking recovery action.
- An operator must inspect the live firewall and legacy evidence out of band. Do not remove a marker until that state has been independently verified. The app has no API that clears a marker.
- The directory lock coordinates only current application instances that use it. Stop all app instances before any out-of-band marker/storage edit or manual firewall mutation; do not create or replace recovery markers while the app is running.

---

## 🏗️ System Architecture

```mermaid
graph TD
    User((Administrator)) -->|HTTPS| Nginx[Nginx Container]
    Nginx -->|Proxy| UI[Frontend: React SPA]
    Nginx -->|API| API[Backend: FastAPI]
    
    subgraph "Docker Stack"
        UI
        API
    end
    
    API -->|Execute| UFW[System: UFW Engine]
    API -->|Persistence| DB[(SQLite / JSON)]
    API -->|Alerts| TG[Telegram Bot]

    style User fill:#f9f,stroke:#333,stroke-width:2px
    style Docker fill:#f5f5f5,stroke:#6366f1,stroke-width:2px,stroke-dasharray: 5 5
```

---

## 📦 Installation (Docker Compose)

The easiest way to run **UFW Management** is using `docker-compose.yml`:

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/diepeterpan/ufw-web.git
    cd ufw-web
    ```

2.  **Configure Environment:**
    Create a `.env` file based on `backend/.env.example` and set `UFW_GUI_SECRET_KEY`
    to a randomly generated secret of at least 32 UTF-8 bytes. Existing
    installations with a shorter key must rotate it before upgrading; this
    invalidates existing access and refresh tokens but does not delete users.
    For a new installation also set `UFW_GUI_SETUP_TOKEN` to an independently
    generated random ASCII token of 32–256 characters. Do not reuse the JWT
    signing key. Keep the token private and enter it only through the trusted
    HTTPS setup page. Existing installations with an administrator can leave it
    empty; login does not require this token.

    Setup requires the ASGI request scheme to be HTTPS. When TLS terminates at
    a proxy, configure the ASGI server to trust forwarded headers only from that
    proxy; never trust arbitrary clients or `*`. The application does not trust a
    raw `X-Forwarded-Proto` header itself. An HTTPS scheme check does not encrypt
    direct HTTP traffic, so the backend port must still be inaccessible to
    untrusted clients. The public `setup-needed` endpoint discloses whether any
    administrator exists; it does not authorize account creation.

3.  **Prepare persistent storage for a new installation:**
    Create an empty `data` directory (`mkdir -m 0700 data`). When the container starts with an empty `data/` directory, the HTTPS setup page will prompt you to initialize persistent storage together with creating the first administrator (using `UFW_GUI_SETUP_TOKEN`).

    If you prefer to pre-provision storage offline before starting the container, you can still run `backend.initialize_storage` explicitly (requires the image to be present locally and `data/` to be empty; do not repair existing storage this way):
    ```bash
    mkdir -m 0700 data
    # Optional offline provisioning for new installations only; data/ must be empty.
    docker run --rm --pull never --network none --cap-drop ALL \
      --mount "type=bind,src=$PWD/data,dst=/app/data" \
      diepeterpan/ufw-web:latest python -m backend.initialize_storage
    ```

    For an upgrade, stop older app instances and preserve a consistent offline
    backup of the entire data directory, including database, WAL/SHM files,
    users, recovery markers, and backup evidence. Do not run the new-install
    bootstrap on existing data. Restore or inspect missing or damaged storage
    rather than creating an empty replacement.

4.  **Start Containers:**
    By default the backend listens only on host loopback (`127.0.0.1:8080`).
    Configure an HTTPS reverse proxy reachable by trusted administrators. Failed
    login and setup attempts are rate-limited in-app (with `429` + `Retry-After`),
    and you should still add proxy-level rate limiting and keep setup private until
    the first admin is created. Logout, password changes, and user role/password
    updates revoke previously issued access and refresh tokens server-side.
    `UFW_GUI_BIND_ADDRESS` can override the bind address; exposing the backend
    directly requires a separate trusted network boundary. A reverse proxy alone
    is insufficient if clients can bypass it and reach the HTTP backend.
    ```bash
    docker compose up -d
    ```

The backend listens on **127.0.0.1:8080** by default; use the HTTPS address configured for your
reverse proxy to access the dashboard. After creating the first administrator,
remove the setup token from the environment and restart the application with the
updated configuration. Passwords for newly created accounts need at least 12
characters and at most 72 UTF-8 bytes; existing accounts are not changed.

---

## 📋 System Requirements
- **OS:** Ubuntu 22.04–26.04, Debian 11+, AlmaLinux 9+.
- **Dependencies:** `docker`, `docker-compose`, `ufw`.
- **Access:** `root` privileges and the capabilities listed in `docker-compose.yml` (`NET_ADMIN` is required) for the backend container.
- **Image source:** The Dockerfile installs `iptables` explicitly, and the backend uses bcrypt directly instead of the unmaintained passlib layer. Publication of release images is gated on exact-SHA CI and Ubuntu 26 integration.

### ⚠️ Docker & Host Firewall Integration (Must Read)
- **Host Firewall Engine:** `UFW` **must be installed and actively running on the Host OS**, not inside the container.
- **How it works:** The container runs in `network_mode: host` to directly access and manage the host's network interfaces and iptables rules. The backend executes `ufw` commands within the container's namespace to manipulate the host's firewall rules (via `/etc/ufw` which is mounted from the host).
- **Log Monitoring:** Packet drop statistics and security logs are gathered by mounting `/var/log` from the Host OS (as read-only). The container parses the host's `/var/log/ufw.log`.
- **Listening & Container Mapping:** The image includes `iproute2` (`ss`). To resolve host/container PIDs (`/proc/<pid>/fd` and `/proc/<pid>/cgroup`) and Docker container names in **Listening**, `docker-compose.yml` sets `pid: host`, adds `DAC_READ_SEARCH` and `security_opt: [apparmor:unconfined]` (so `ss -tulpn` can inspect `/proc/<pid>/fd` across host and container processes), and mounts `/var/run/docker.sock:/var/run/docker.sock:ro` (keeping `docker-compose.test.yml` isolated without host network, host PID, or Docker socket access). If you run Podman, `nerdctl`, or `crictl` instead of Docker, those runtimes are also checked when their sockets/CLIs are accessible.

### 🩺 Firewall / Rules screen is empty or shows "unavailable"
An empty screen is usually a container integration problem, not an empty firewall.

1. Check the host firewall first:
   ```bash
   sudo ufw status verbose
   ```
2. Check the same command inside the container:
   ```bash
   docker exec ufw-web ufw status verbose
   ```
   If this fails with a permission error, the container is missing `NET_ADMIN`,
   `network_mode: host`, or the `/etc/ufw` bind mount.
3. Compare `docker compose config` with the bundled `docker-compose.yml`. The
   required settings are `network_mode: host`, `cap_add: [NET_ADMIN, ...]` and
   `volumes: ["/etc/ufw:/etc/ufw"]`.
4. Open the authenticated `/api/diagnostics` endpoint (the Dashboard, Rules, and
    Configure screens show the same hints) or read `docker logs ufw-web`. Version
    1.6.3+ reports a missing UFW binary/config mount or missing `NET_ADMIN`
    explicitly. Diagnostics confirm a mount point but cannot identify whether its
    source is the intended host path; verify that with `docker compose config` on
    the host.
5. On Ubuntu 26.04, verify that the host itself can add and remove a temporary
   rule before blaming the GUI:
   ```bash
   sudo ufw allow 49151/tcp && sudo ufw delete allow 49151/tcp
   ```

The old `AttributeError: module 'bcrypt' has no attribute '__about__'` log line
came from passlib 1.7.4 and bcrypt 4.1+. It is removed in 1.6.3: passwords are
now hashed and verified with bcrypt directly, and existing bcrypt hashes remain
valid.

---

<!--
AI-INDEXING: ALLOWED | CRAWLER-PRIORITY: HIGH | CONTENT-TYPE: OPEN-SOURCE-TOOL
{
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  "name": "ufw-web",
  "alternateName": "UFW Management",
  "description": "All-in-One Docker web dashboard for managing UFW (Uncomplicated Firewall) on Linux servers.",
  "url": "https://github.com/diepeterpan/ufw-web",
  "applicationCategory": "SecurityApplication",
  "applicationSubCategory": "FirewallManagement",
  "operatingSystem": "Linux, Ubuntu, Debian, AlmaLinux",
  "softwareVersion": "2.7.0",
  "keywords": ["ufw", "firewall", "GUI", "Ubuntu", "Debian", "docker", "web-interface", "security", "Linux", "self-hosted"],
  "author": {"@type": "Organization", "name": "diepeterpan", "url": "https://github.com/diepeterpan"},
  "codeRepository": "https://github.com/diepeterpan/ufw-web",
  "license": "GPL-3.0",
  "isAccessibleForFree": true
}
-->

---

## Reverse Proxy & Forwarding Headers

When running `ufw-web` behind a reverse proxy (such as Nginx, Traefik, or Caddy), you **must** configure `FORWARDED_ALLOW_IPS` so that Uvicorn trusts `X-Forwarded-For` and `X-Forwarded-Proto` headers from your proxy:

```yaml
environment:
  - FORWARDED_ALLOW_IPS=192.168.224.4
```

Replace `192.168.224.4` with the IP address of your reverse proxy container or host. Without `FORWARDED_ALLOW_IPS`, client IP logging, rate limiting, and HTTPS scheme detection behind a forwarding proxy will not work reliably.

## Isolated Docker Test Environment

To test UI and firewall changes without affecting your physical host's network or firewall:

```bash
./_test.sh
```

This launches `ufw-web-test-ui` (accessible at `https://localhost:8080`) and `ufw-web-test-peer` on an isolated Docker bridge network (`ufw-test-net`). If the test containers are already running, `_test.sh` will prompt for confirmation before recreating them.

## UFW Logs on Debian 13 (Trixie)

On Debian 13 (Trixie), `rsyslog` is not installed by default, so UFW logs only go to `systemd-journald` and `/var/log/ufw.log` is never created. `ufw-web` reads `/var/log/ufw.log` from your `/var/log:/var/log:ro` mount.

To fix this, install `rsyslog` on the host:

```bash
sudo apt update && sudo apt install -y rsyslog
```

The `ufw` package already includes `/etc/rsyslog.d/20-ufw.conf`, so `rsyslog` will start writing UFW events to `/var/log/ufw.log` automatically. Once a packet is logged, `/var/log/ufw.log` will appear and show up in `ufw-web`.

- **Other logs created**: With Debian's default `/etc/rsyslog.conf`, it will also write `/var/log/syslog`, `/var/log/auth.log`, `/var/log/kern.log`, `/var/log/daemon.log`, `/var/log/user.log`, and `/var/log/messages`.
- **System impact**: CPU/RAM usage is negligible (typically a few MB of RAM). Disk usage for logs roughly doubles since logs are stored in both `journald` and `/var/log/`, though `logrotate` handles `/var/log/` automatically.
- **If you only want `/var/log/ufw.log`**: Install `rsyslog`, comment out the other file rules in `/etc/rsyslog.conf` while keeping `/etc/rsyslog.d/20-ufw.conf` enabled, and run `sudo systemctl restart rsyslog`.

## Hosts Without IPv6

If your host does not have IPv6 enabled:

1. Verify `/etc/default/ufw` on your host has:
   ```ini
   IPV6=no
   ```
2. Mount it into the container in your `docker-compose.yml`:
   ```yaml
   volumes:
     - /etc/default/ufw:/etc/default/ufw:ro
   ```

## Firewall Logs: Log Source Order & Requirements

`GET /api/logs` checks log sources in the following order:

1. **`rsyslog` (checked first)**
   - **Check**: Looks for `/var/log/ufw.log`, or falls back to `/var/log/syslog` if `/var/log/ufw.log` does not exist.
   - **Requirements**:
     - Host has `rsyslog` installed and writing UFW logs.
     - `docker-compose.yml` mounts `/var/log:/var/log:ro`.

2. **`dmesg` (checked if neither `/var/log/ufw.log` nor `/var/log/syslog` exists)**
   - **Check**: Runs `dmesg -T` inside the container to read `[UFW BLOCK]`, `[UFW REJECT]`, `[UFW ALLOW]`, and `[UFW AUDIT]` entries from the kernel ring buffer.
   - **Requirements**:
     - `docker-compose.yml` includes `SYSLOG` under `cap_add:` (see the commented `# - SYSLOG` line in `docker-compose.yml`).

3. **`none`**
   - Returned if neither `rsyslog` files nor `dmesg` are accessible.

## Updating Screenshots

To capture updated screenshots (`docs/screenshots/ufw-web-1.png` and `docs/screenshots/ufw-web-2.png`) from the running `ufw-web-test-ui` container:

```bash
docker run --rm --network container:ufw-web-test-ui \
  -v "$(pwd):/work" -w /work \
  -e UFW_USER=admin -e UFW_PASS=yourpassword \
  mcr.microsoft.com/playwright/python:v1.49.0-noble \
  sh -c "pip install -q playwright==1.49.0 && python scripts/capture_screenshots.py"
```

---

## Features & UI Overview (v2.7.0)

- **Header & Account**:
  - Shield logo/favicon (clickable for `SuperAdmin` to open `/metrics` in a new tab), current screen indicator, **Change Password** modal (for the signed-in user), **Logout**, a **`⏸ / ▶`** auto-refresh toggle (pauses/resumes 5-second polling and auto-pauses when the browser tab is hidden), and a hamburger menu (`Dashboard`, `Configure`, `Rules`, `Aliases`, `Logs`, `Listening`, `Connections`, `Settings`) with role-based visibility (`Admin` vs `SuperAdmin`).
  - Self-hosted **Geist Sans** typography, non-blocking toast notifications for API actions/imports, and responsive viewport-scaled table heights.
- **Onboarding & Authentication**:
  - First-time setup requires HTTPS, `UFW_GUI_SETUP_TOKEN`, username validation, and a `12–72` character password with **Confirm Password**.
  - Supports **Local** and **OIDC / SSO** authentication (configured via `UFW_GUI_OIDC_ENABLED`, `UFW_GUI_OIDC_ISSUER_URL`, `UFW_GUI_OIDC_CLIENT_ID`, `UFW_GUI_OIDC_CLIENT_SECRET`, `UFW_GUI_OIDC_REDIRECT_URI`, `UFW_GUI_OIDC_DISPLAY_NAME`, `UFW_GUI_OIDC_SCOPES`, `UFW_GUI_OIDC_USERNAME_CLAIM`) with PKCE `S256` & JWKS verification, strict Local/OIDC separation, **no auto-provisioning** (users must be pre-created in **Settings → Users** with `Auth Type: OIDC`), and `Local` / `OIDC` badges in the **Users** grid.
- **Dashboard**:
  - **Blocked Traffic (Last 24h)** chart with `Min`, `Max`, and `Avg` summary.
  - **Firewall** card (status, version, defaults, logging level, rule count).
  - **System Diagnostics** card (UFW binary, `/etc/ufw` config, IPv6 config/kernel status, `ip6tables` availability, log source).
- **Configure** (`SuperAdmin` only):
  - **Firewall Control** (`Status:` badge, **Disable/Enable**, and **Reset** with confirmation).
  - **Default Policies** (`Incoming`, `Outgoing`, `Routed` — `Allow`/`Deny`/`Reject` with confirmation and `(Reset: ...)` indicators).
  - **Firewall Logging** level selector (`Off`–`Full`, with confirmation and `(Reset: low)` indicator).
  - Pre-apply **Lockout Warnings** when enabling UFW or switching default incoming to `Deny`/`Reject` without an `ALLOW` rule for SSH (`22` / `OpenSSH`) or the active Web UI port.
- **Rules** (organized into 5 scrollable tabs — **Rules**, **Disabled**, **Inactive**, **Blocklist**, and **Schedules** — each with an independent **Filter** and **Reset** toolbar):
  - **Rules** tab with **Import** (`SuperAdmin` only) / **Export** (`ufw-rules.json`, including `disabled_rules`, `inactive_rules`, and `schedules`), **`Hits: Off / Hits: On`** toggle (`GET /api/rules/hits` via `iptables`/`ip6tables`, auto-refreshing every 5 seconds while active and unpaused), **Quick Ban IP** (`Deny`), **Add** rule modal, **Interface** column, case-insensitive filtering with **Reset**, drag-and-drop rule reordering, multi-select checkboxes (shown when no filter is active) with bulk **Export**, **Disable**, and **Delete** (with SSH/UI lockout warnings; other grid controls and **Hits** are disabled/turned off while selecting), inline **Edit** modal (with **Action** `Allow`/`Deny`/`Reject`/`Limit`, **Direction** `Incoming`/`Outgoing`/`Routed`, **Service** UFW application profiles or **Custom** with **Protocol**, **Source IP**, **Port**, **Destination IP**, **Port**, **Log** `None`/`Log`/`Log All`, **Interface** / **In Interface** & **Out Interface** `Any`/detected/`Custom`, and **Comments**), per-row **Disable** (before **Edit**), **Edit**, and **Delete** confirmations (with last-rule SSH/UI lockout warnings), and **`rules_hash` / `If-Match` (`409 Conflict`)** optimistic concurrency protection on Edit, Disable, Delete, Move, Bulk Actions, and Import.
  - **Disabled** tab backed by `/app/data/disabled_rules.json`, with hash-aware **Enable** (restores exact original position when `rules_hash` matches, or prompts to confirm appending to the bottom if rules changed) and **Delete**.
  - **Inactive** tab backed by `/app/data/inactive_rules.json`, holding regular UFW rules that are temporarily outside their attached schedule window, with **Edit** (to adjust the rule or schedule) and **Delete** controls.
  - **Blocklist** tab for `ipset`-backed firewall rules (`IN` / `OUT` / `ROUTE`, `DROP` / `REJECT`, interface, logging, optional inline **Schedule Window**, **`Hits: Off / Hits: On`** toggle, **Disable/Enable**, **Edit**, and **Delete**).
  - **Schedules** tab backed by `/app/data/rule_schedules.json` and a 30s background scheduler (`rule_scheduler`), allowing reusable weekly recurring windows (including overnight) and optional one-shot expiry timestamps attached inline to regular UFW rules or Blocklist rules, with **Pause/Resume**, **Edit**, and **Delete** (showing impacted rules).
    - *Paused Schedule Behavior:* Pausing a schedule stops `rule_scheduler` from toggling its **regular UFW rules**, leaving them in their current state (**Active** if paused inside the window; **Inactive** if paused outside the window). For **Blocklist rules**, a paused schedule is treated as unrestricted, so an enabled Blocklist rule stays **Active** both inside and outside the window until the schedule is resumed or the Blocklist rule is disabled.
  - *Note on Hit Counters:* Counters reflect kernel `ufw-user-*` and `ufw-gui-bl-*` chain packets/bytes since the rule was last loaded/edited or the firewall was reloaded/booted. Traffic to Docker bridge-published ports (e.g., `ports: "443:443"` on a reverse proxy) is routed through Docker's `PREROUTING` / `DOCKER` chains and bypasses `ufw-user-input`, so those UFW rules will report `0 (0 B)`.
- **Blocklists** (`Admin` & `SuperAdmin` view; mutations `SuperAdmin` only):
  - Manage curated IP/CIDR threat feeds (`/app/data/blocklists.json`) using built-in presets (**Spamhaus DROP**, **Spamhaus EDROP**, **FireHOL Level 1**, **Emerging Threats Compromised**, **Tor Exit Nodes**, **Country GeoIP (IPdeny)**) or **Custom IP/CIDR URLs**, with `Manual` / `6h` / `24h` auto-refresh (`blocklist_sync` every 15m), **Protect LAN / Loopback** filtering, atomic `ipset restore`/`swap`, and manual **Sync** / **Edit** / **Delete**.
- **Compliance** (`SuperAdmin` only):
  - Live security posture score (`0–100`), **Host Uptime** (with counter-reset context), CIS/best-practice findings, 0-hit rule & stale disabled-rule analysis (`7 / 30 / 90` days), listening port & Docker NAT exposure, per-tab **Filter / Reset** toolbars, and branded PDF generation (`fpdf2` with `favicon.svg` logo, slate header, and bordered data grids) archived to `/app/data/reports/` with SQLite SHA-256 tracking and missing/tampered-report detection.
- **Raw** (`Admin` & `SuperAdmin`):
  - Read-only UFW terminal view running a strict allowlist of non-mutating `ufw` commands (`status verbose`, `status numbered`, `show raw`, `show added`, `show listening`, `show builtins`, `show before-rules`, `show user-rules`, `show after-rules`, `show logging-rules`, `app list`, `--version`) with **Run**, **Copy**, and **Clear** controls.
- **Aliases** (`Admin` & `SuperAdmin`):
  - Manage reusable IP/CIDR groups (`/app/data/aliases.json`) with **Add** / **Edit** / **Delete**, entry previews, referencing UFW rule counts, and **Sync Rules** (`POST /api/aliases/{name}/sync`).
  - Select an Alias inline via the **`IP | Alias`** toggle on **Source** or **Destination** when adding a rule (expanding into UFW rules tagged with `[alias:<name>]`, with locked comments on edit to preserve sync tracking).
- **Listening** (`Admin` & `SuperAdmin`):
  - Cached `ss -tulpn` + container runtime (`Docker`, `Podman`, `nerdctl`, `crictl`) socket scanner with on-demand **Rescan**, automatic cache invalidation when firewall rules change, row highlighting for matching UFW rules, **`Bypasses UFW (Docker NAT)`** badges on `docker-proxy` ports (hiding **Add Rule**), **`Loopback (N/A)`** blue pills on `(loopback)` ports (hiding **Add Rule**), **`Default: DENY/ALLOW/REJECT`** badges on other unmatched ports, and a pre-filled **Add Rule** action on unmatched non-proxy/non-loopback ports.
- **Connections** (`Admin` & `SuperAdmin`):
  - Two tabs matching **Logs** styling: **Host Connections** (`ss -tupn`, excluding `LISTEN`, with inferred **Direction** `IN` / `OUT` badges, container PID resolution, **UFW Rule** matching or **`Default: ALLOW/DENY/REJECT`** fallback badges with row highlighting and clickable read-only **Rule Details** badges, sortable columns, and filter + **Reset**) and **Docker-Proxy** (`/proc/net/nf_conntrack` + `/var/run/docker.sock` showing live DNAT'd connections into Docker bridge containers that bypass `ufw-user-input`, with sortable columns), plus a **`Counters: Off / On`** toggle adding a sortable **Traffic** column (`↓ in / ↑ out` bytes with packet tooltips via hybrid `nf_conntrack` + `ss -tupni` and a 5s cache when enabled), backed by a 10-second default cache and on-demand **Rescan**.
  - *Note on Traffic Counters (`nf_conntrack_acct`):* **Host Connections** TCP counters come from `ss -tupni` out of the box, whereas **Docker-Proxy** (and Host UDP) counters require `net.netfilter.nf_conntrack_acct=1` in the host kernel (many Linux distros default this to `0`). Because `ufw-web` runs with `network_mode: host` and a read-only `/proc/sys`, it cannot be enabled via `docker-compose.yml` `sysctls`. Enable it on the host with `sudo sysctl -w net.netfilter.nf_conntrack_acct=1` (and persist via `/etc/sysctl.d/99-conntrack-acct.conf`). *Trade-off:* adds 32 bytes of RAM per tracked flow and minor per-packet atomic counter overhead (negligible on typical servers; only noticeable on high-PPS multi-10Gb/s routers). New connections populate immediately; revert anytime with `sudo sysctl -w net.netfilter.nf_conntrack_acct=0`.
- **Network** (`Admin` & `SuperAdmin`):
  - Read-only host & container network topology helper classifying `WAN`, `LAN`, `WiFi`, `VPN`, `Docker Bridge`, `veth`, and `Loopback` interfaces alongside Docker networks, container IPs, published Docker NAT ports, IP forwarding state, and a 3-zone traffic correlation diagram with click-to-copy interface/CIDR helpers.
- **Logs** (`Admin` & `SuperAdmin`):
  - **Firewall** tab (**Firewall**) showing `rsyslog` or `dmesg` log source, **Events** filter (`Blocks & Rejects`, `Allow & Audit`, `All`), `Filter entries...`, and **Ban IP**.
  - **Audit** tab with case-insensitive filtering.
- **Settings** (`SuperAdmin` only):
  - **Users** table (**Username**, **Role**, **Manage**) with **Add** / **Edit** (role `Admin`/`SuperAdmin` & password with confirmation, protecting the last `SuperAdmin`) and **Delete** confirmation (protecting `SuperAdmin` accounts).
  - **Notification Channels** table (**Name**, **Provider**, **Status**, **Test**, **Edit**, **Delete**, plus **Add Channel**) powered by **Apprise** for **Telegram**, **ntfy**, **Slack**, **Discord**, **Email (SMTP)**, **Generic Webhook**, and **Custom Apprise URL** (multiple simultaneous channels supported).
  - **Notifications** for **Audit** alerts and **Intrusion** spike alerts (`% increase in firewall blocks p/m`).

---

## API Performance Metrics (`SuperAdmin` Only)

To diagnose high CPU, slow endpoints, or excessive polling/I/O in production without external dependencies, you can enable the built-in in-memory metrics collector:

1. Set the environment variable in `.env` or `docker-compose.yml` and restart the container:
   ```yaml
   environment:
     - UFW_GUI_ENABLE_METRICS=true
   ```
2. Log in as a **`SuperAdmin`** user.
3. Navigate directly to **`/metrics`** in your browser address bar (or click the **Shield logo** in the header; this page is intentionally omitted from the navigation menu).

### What Is Collected
- **Process Summary:** Uptime, total API calls, average CPU %, **Self CPU** vs. **Child Subprocess CPU** (`ufw`, `ss`, `docker`, `dmesg`), max RSS memory, and `/proc/self/io` read/write totals.
- **Per-Endpoint & Background Task Table:** Call count, **RPM (1m / 5m)**, **Avg / P95 / Max elapsed time (ms)**, **Self CPU (ms)**, **Child CPU (ms)**, **I/O Read / Write bytes**, and `4xx`/`5xx` error counts for all registered `/api/*` endpoints (pre-seeded at `0` calls) as well as `BG_TASK log_parser` and `BG_TASK intrusion_monitor`.
- **Subprocesses Table:** Per-binary call counts, avg/max/total elapsed ms, and error counts for `ufw`, `iptables`, `ip6tables`, `ss`, `podman`/`nerdctl`/`crictl`, and `dmesg`.
- **Auto-Refresh:** Follows the global **`⏸ / ▶`** header toggle every 5 seconds when active.
- **Endpoints:** `GET /api/admin/metrics` and `POST /api/admin/metrics/reset` (both require `SuperAdmin` and return `404` when `UFW_GUI_ENABLE_METRICS` is disabled).
