import { useState, useEffect, useMemo, useRef } from "react"
import "./App.css"
import SetupForm from "./components/SetupForm"
import LoginForm from "./components/LoginForm"
import OverviewDashboard from "./components/OverviewDashboard"
import Dashboard from "./components/Dashboard"
import AdminPanel from "./components/AdminPanel"
import ConfigurePanel from "./components/ConfigurePanel"
import PortsPanel from "./components/PortsPanel"
import ConnectionsPanel from "./components/ConnectionsPanel"
import AliasesPanel, { type AliasItem } from "./components/AliasesPanel"
import BlocklistsPanel from "./components/BlocklistsPanel"
import CompliancePanel from "./components/CompliancePanel"
import RawUfwPanel from "./components/RawUfwPanel"
import SettingsPanel from "./components/SettingsPanel"
import MetricsPanel from "./components/MetricsPanel"
import NetworkPanel from "./components/NetworkPanel"
import ChangePasswordModal from "./components/ChangePasswordModal"
import { useToast } from "./components/Toast"
import { useI18n } from "./i18n"

function readAuthToken(): string | null {
  try {
    return window.localStorage.getItem("ufw_token")
  } catch {
    return null
  }
}

function writeAuthToken(token: string | null): void {
  try {
    if (token) window.localStorage.setItem("ufw_token", token)
    else window.localStorage.removeItem("ufw_token")
  } catch {
    // Authentication remains available in memory until this page is closed.
  }
}

function App() {
  const { t, roleLabel } = useI18n()
  const { showToast } = useToast()
  const [token, setToken] = useState(readAuthToken)
  const [oidcError, setOidcError] = useState<string | null>(null)
  const [user, setUser] = useState<any>(null)
  const [setupNeeded, setSetupNeeded] = useState<boolean | null>(null)
  const [storageInitialized, setStorageInitialized] = useState<boolean>(true)
  const [view, setView] = useState(() =>
    typeof window !== "undefined" &&
    window.location.pathname.replace(/\/+$/, "") === "/metrics"
      ? "metrics"
      : "dashboard"
  )
  const [menuOpen, setMenuOpen] = useState(false)
  const [changePasswordOpen, setChangePasswordOpen] = useState(false)
  const [pollingPaused, setPollingPaused] = useState(false)
  const menuRef = useRef<HTMLDivElement | null>(null)
  const fetchInFlightRef = useRef(false)
  const [showUfwNotice, setShowUfwNotice] = useState(false)
  const [systemInfo, setSystemInfo] = useState<any>(null)

  // Dashboard state
  const [status, setStatus] = useState<any>(null)
  const [diagnostics, setDiagnostics] = useState<any>(null)
  const [rules, setRules] = useState<any[]>([])
  const [disabledRules, setDisabledRules] = useState<any[]>([])
  const [inactiveRules, setInactiveRules] = useState<any[]>([])
  const [rulesHash, setRulesHash] = useState<string>("")
  const [apps, setApps] = useState<string[]>([])
  const [interfaces, setInterfaces] = useState<string[]>([])
  const [aliases, setAliases] = useState<AliasItem[]>([])
  const [fwLogs, setFwLogs] = useState<any[]>([])
  const [logSource, setLogSource] = useState<string>("none")
  const [loggingLevel, setLoggingLevel] = useState<string>("off")
  const [logEventFilter, setLogEventFilter] = useState<string>("blocks")
  const [stats, setStats] = useState<any[]>([])
  const [apiLoading, setApiLoading] = useState(false)
  const [recoveryStatus, setRecoveryStatus] = useState<any>(null)
  const [portsData, setPortsData] = useState<any>(null)
  const [connectionsData, setConnectionsData] = useState<any>(null)
  const [networkData, setNetworkData] = useState<any>(null)
  const [showConnectionCounters, setShowConnectionCounters] = useState(false)

  // Admin state
  const [auditLogs, setAuditLogs] = useState<any[]>([])
  const [users, setUsers] = useState<any[]>([])

  // Settings state
  const [tgConfig, setTgConfig] = useState({
    tg_enabled: false,
    tg_token: "",
    tg_chat_id: "",
    tg_token_configured: false,
    notify_audit: true,
    notify_intrusion: false,
    intrusion_threshold_pct: 25,
  })
  const [notifyChannels, setNotifyChannels] = useState<any[]>([])
  const [schedules, setSchedules] = useState<any[]>([])
  const [blocklistsData, setBlocklistsData] = useState<{ feeds: any[]; rules: any[] }>({ feeds: [], rules: [] })
  const [blocklistPresets, setBlocklistPresets] = useState<any[]>([])

  const authHeaders = useMemo(
    () => ({ "Authorization": "Bearer " + token, "Content-Type": "application/json" }),
    [token]
  )

  const logout = () => {
    if (token) {
      fetch("/api/auth/logout", {
        method: "POST",
        headers: { Authorization: "Bearer " + token },
      }).catch(() => {})
    }
    writeAuthToken(null)
    setToken(null)
    setUser(null)
  }

  const handleLogin = (newToken: string) => {
    setOidcError(null)
    writeAuthToken(newToken)
    setToken(newToken)
  }

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const oToken = params.get("oidc_token")
    const oErr = params.get("oidc_error")
    if (oToken || oErr) {
      window.history.replaceState(null, "", window.location.pathname || "/")
      if (oToken) {
        handleLogin(oToken)
      } else if (oErr) {
        setOidcError(oErr)
      }
    }
  }, [])

  const checkSetup = async () => {
    try {
      const res = await fetch("/api/auth/setup-needed")
      const data = await res.json()
      setSetupNeeded(data.setup_needed)
      setStorageInitialized(data.storage_initialized !== false)
    } catch (e) { console.error(e) }
  }

  const fetchProfile = async () => {
    if (!token) return
    try {
      const res = await fetch("/api/auth/me", { headers: authHeaders })
      if (res.ok) setUser(await res.json())
      else logout()
    } catch (e) { logout() }
  }

  const apiAction = async (
    url: string,
    method: string,
    body?: any,
    extraHeaders?: Record<string, string>
  ) => {
    setApiLoading(true)
    try {
      const res = await fetch(url, {
        method,
        headers: { ...authHeaders, ...(extraHeaders || {}) },
        body: body ? JSON.stringify(body) : null,
      })
      if (res.ok) {
        fetchData()
        showToast("Changes applied.", "success")
        return
      }

      let error: any = {}
      try { error = await res.json() } catch { /* Keep the HTTP status as a fallback. */ }
      const requiresManualRecovery =
        res.status === 503 &&
        String(error.detail || "").includes("manual_recovery_required")
      if (requiresManualRecovery) {
        setRecoveryStatus({
          mode: "manual_recovery_required",
          unresolved_marker: true,
          automatic_rollback: false,
          firewall_mutations_blocked: true,
        })
      }
      if (requiresManualRecovery) {
        showToast(t("app.manual_recovery_body"), "error", 7000)
      } else if (res.status === 409) {
        fetchData()
        showToast(
          "Firewall rules changed on the server. The list has been refreshed—please review and try again.",
          "warning",
          6500
        )
      } else if (res.status === 400) {
        showToast(t("alert.invalid_request"), "error")
      } else if (res.status === 403) {
        showToast(t("alert.forbidden"), "error")
      } else if (res.status === 503) {
        showToast(t("alert.unavailable"), "error")
      } else {
        showToast(t("alert.action_failed", { status: res.status }), "error")
      }
    } catch {
      showToast(t("alert.backend_unreachable"), "error")
    } finally {
      setApiLoading(false)
    }
  }

  const apiJson = async (
    url: string,
    method: string,
    body?: any
  ): Promise<{ ok: boolean; error?: string; data?: any }> => {
    try {
      const res = await fetch(url, {
        method,
        headers: authHeaders,
        body: body !== undefined ? JSON.stringify(body) : null,
      })
      const data = await res.json().catch(() => ({}))
      if (res.ok) {
        fetchData()
        return { ok: true, data }
      }
      const detail =
        typeof data?.detail === "string"
          ? data.detail
          : `Request failed (HTTP ${res.status})`
      return { ok: false, error: detail, data }
    } catch {
      return { ok: false, error: t("alert.backend_unreachable") }
    }
  }

  useEffect(() => {
    if (view !== "config" && view !== "configure") {
      setShowUfwNotice(false)
      return
    }
    setShowUfwNotice(true)
    const timer = setTimeout(() => setShowUfwNotice(false), 10000)
    return () => clearTimeout(timer)
  }, [view])

  const fetchData = async () => {
    if (!token || !user || fetchInFlightRef.current) return
    fetchInFlightRef.current = true
    const f = async (u: string) => {
      const r = await fetch(u, { headers: authHeaders })
      if (r.status === 401) { logout(); return {} }
      const data = await r.json().catch(() => ({}))
      if (!r.ok) {
        return { ...data, __error: `Request failed (HTTP ${r.status})` }
      }
      return data
    }
    try {
      const reloadRes = await f("/api/reload/status")
      if (!reloadRes.__error) setRecoveryStatus(reloadRes)
      const statusRes = await f("/api/status")
      if (!statusRes.__error) setStatus(statusRes)
      const diagRes = await f("/api/diagnostics")
      if (!diagRes.__error) setDiagnostics(diagRes)

      if (view === "dashboard") {
        const sysRes = await f("/api/system-info")
        if (!sysRes.__error) setSystemInfo(sysRes)
        const rulesRes = await f("/api/rules")
        if (!rulesRes.__error && !rulesRes.error) {
          setRules(rulesRes.rules || [])
          setRulesHash(rulesRes.rules_hash || "")
        }
        const disabledRes = await f("/api/rules/disabled")
        if (!disabledRes.__error && Array.isArray(disabledRes.disabled_rules)) {
          setDisabledRules(disabledRes.disabled_rules)
        }
        const inactiveRes = await f("/api/rules/inactive")
        if (!inactiveRes.__error && Array.isArray(inactiveRes.inactive_rules)) {
          setInactiveRules(inactiveRes.inactive_rules)
        }
        const logsRes = await f("/api/logs")
        if (!logsRes.__error) setLogSource(logsRes.source || "none")
        const statsRes = await f("/api/stats")
        if (!statsRes.__error) setStats(statsRes.hourly || [])
      }

      if (view === "config") {
        const rulesRes = await f("/api/rules")
        if (!rulesRes.__error && !rulesRes.error) {
          setRules(rulesRes.rules || [])
          setRulesHash(rulesRes.rules_hash || "")
        }
        const disabledRes = await f("/api/rules/disabled")
        if (!disabledRes.__error && Array.isArray(disabledRes.disabled_rules)) {
          setDisabledRules(disabledRes.disabled_rules)
        }
        const inactiveRes = await f("/api/rules/inactive")
        if (!inactiveRes.__error && Array.isArray(inactiveRes.inactive_rules)) {
          setInactiveRules(inactiveRes.inactive_rules)
        }
        const appsRes = await f("/api/apps")
        if (!appsRes.__error) setApps(appsRes.apps || [])
        const ifacesRes = await f("/api/interfaces")
        if (!ifacesRes.__error) setInterfaces(ifacesRes.interfaces || [])
        const aliasesRes = await f("/api/aliases")
        if (!aliasesRes.__error && Array.isArray(aliasesRes.aliases)) {
          setAliases(aliasesRes.aliases)
        }
        const schedRes = await f("/api/schedules")
        if (!schedRes.__error && Array.isArray(schedRes.schedules)) {
          setSchedules(schedRes.schedules)
        }
        const blRes = await f("/api/blocklists")
        if (!blRes.__error && Array.isArray(blRes.feeds)) {
          setBlocklistsData({ feeds: blRes.feeds, rules: blRes.rules || [] })
        }
      }

      if (view === "blocklists") {
        const blRes = await f("/api/blocklists")
        if (!blRes.__error && Array.isArray(blRes.feeds)) {
          setBlocklistsData({ feeds: blRes.feeds, rules: blRes.rules || [] })
        }
        const presetsRes = await f("/api/blocklists/presets")
        if (!presetsRes.__error && Array.isArray(presetsRes.presets)) {
          setBlocklistPresets(presetsRes.presets)
        }
      }

      if (view === "aliases") {
        const rulesRes = await f("/api/rules")
        if (!rulesRes.__error && !rulesRes.error) {
          setRules(rulesRes.rules || [])
          setRulesHash(rulesRes.rules_hash || "")
        }
        const disabledRes = await f("/api/rules/disabled")
        if (!disabledRes.__error && Array.isArray(disabledRes.disabled_rules)) {
          setDisabledRules(disabledRes.disabled_rules)
        }
        const inactiveRes = await f("/api/rules/inactive")
        if (!inactiveRes.__error && Array.isArray(inactiveRes.inactive_rules)) {
          setInactiveRules(inactiveRes.inactive_rules)
        }
        const aliasesRes = await f("/api/aliases")
        if (!aliasesRes.__error && Array.isArray(aliasesRes.aliases)) {
          setAliases(aliasesRes.aliases)
        }
        const schedRes = await f("/api/schedules")
        if (!schedRes.__error && Array.isArray(schedRes.schedules)) {
          setSchedules(schedRes.schedules)
        }
        const blRes = await f("/api/blocklists")
        if (!blRes.__error && Array.isArray(blRes.feeds)) {
          setBlocklistsData({ feeds: blRes.feeds, rules: blRes.rules || [] })
        }
      }

      if (view === "blocklists") {
        const blRes = await f("/api/blocklists")
        if (!blRes.__error && Array.isArray(blRes.feeds)) {
          setBlocklistsData({ feeds: blRes.feeds, rules: blRes.rules || [] })
        }
        const presetsRes = await f("/api/blocklists/presets")
        if (!presetsRes.__error && Array.isArray(presetsRes.presets)) {
          setBlocklistPresets(presetsRes.presets)
        }
      }

      if (view === "ports") {
        const sysRes = await f("/api/system-info")
        if (!sysRes.__error) setSystemInfo(sysRes)
        const portsRes = await f("/api/ports")
        if (!portsRes.__error) setPortsData(portsRes)
        const appsRes = await f("/api/apps")
        if (!appsRes.__error) setApps(appsRes.apps || [])
        const ifacesRes = await f("/api/interfaces")
        if (!ifacesRes.__error) setInterfaces(ifacesRes.interfaces || [])
      }

      if (view === "connections") {
        const sysRes = await f("/api/system-info")
        if (!sysRes.__error) setSystemInfo(sysRes)
        const connRes = await f(`/api/connections?counters=${showConnectionCounters}`)
        if (!connRes.__error) setConnectionsData(connRes)
      }

      if (view === "network") {
        const netRes = await f("/api/network")
        if (!netRes.__error) setNetworkData(netRes)
      }

      if (view === "admin") {
        const auditRes = await f("/api/audit-logs")
        if (!auditRes.__error) setAuditLogs(auditRes.logs || [])
        const logsRes = await f(`/api/logs?event_filter=${encodeURIComponent(logEventFilter)}`)
        if (!logsRes.__error) {
          setFwLogs(logsRes.logs || [])
          setLogSource(logsRes.source || "none")
        }
      }

      if (view === "configure" && user.role === "superadmin") {
        const sysRes = await f("/api/system-info")
        if (!sysRes.__error) setSystemInfo(sysRes)
        const rulesRes = await f("/api/rules")
        if (!rulesRes.__error && !rulesRes.error) {
          setRules(rulesRes.rules || [])
          setRulesHash(rulesRes.rules_hash || "")
        }
        const disabledRes = await f("/api/rules/disabled")
        if (!disabledRes.__error && Array.isArray(disabledRes.disabled_rules)) {
          setDisabledRules(disabledRes.disabled_rules)
        }
        const inactiveRes = await f("/api/rules/inactive")
        if (!inactiveRes.__error && Array.isArray(inactiveRes.inactive_rules)) {
          setInactiveRules(inactiveRes.inactive_rules)
        }
        const logStatus = await f("/api/logging")
        if (!logStatus.__error) setLoggingLevel(logStatus.level || "off")
      }

      if (view === "settings" && user.role === "superadmin") {
        const uData = await f("/api/users")
        if (Array.isArray(uData)) setUsers(uData)
        const chData = await f("/api/notifications/channels")
        if (!chData.__error && Array.isArray(chData.channels)) {
          setNotifyChannels(chData.channels)
        }
        const settings = await f("/api/settings")
        if (!settings.__error) {
          setTgConfig({
            tg_enabled: Boolean(settings.tg_enabled),
            tg_token: "",
            tg_chat_id: settings.tg_chat_id || "",
            tg_token_configured: Boolean(settings.tg_token_configured),
            notify_audit: settings.notify_audit !== undefined ? Boolean(settings.notify_audit) : true,
            notify_intrusion: Boolean(settings.notify_intrusion),
            intrusion_threshold_pct: settings.intrusion_threshold_pct ?? 25,
          })
        }
      }
    } catch (e) {
      console.error(e)
    } finally {
      fetchInFlightRef.current = false
    }
  }

  useEffect(() => { checkSetup() }, [])
  useEffect(() => { if (token) fetchProfile() }, [token])
  useEffect(() => {
    if (token && user) {
      fetchData()
      if (
        view === "settings" ||
        view === "metrics" ||
        pollingPaused
      ) {
        return
      }
      const interval = setInterval(() => {
        if (!document.hidden) fetchData()
      }, 5000)
      const onVisibility = () => {
        if (!document.hidden) fetchData()
      }
      document.addEventListener("visibilitychange", onVisibility)
      return () => {
        clearInterval(interval)
        document.removeEventListener("visibilitychange", onVisibility)
      }
    }
  }, [token, user, view, logEventFilter, pollingPaused, showConnectionCounters])

  useEffect(() => {
    if (!menuOpen) return
    const handleClickOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false)
      }
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false)
    }
    document.addEventListener("mousedown", handleClickOutside)
    document.addEventListener("keydown", handleKeyDown)
    return () => {
      document.removeEventListener("mousedown", handleClickOutside)
      document.removeEventListener("keydown", handleKeyDown)
    }
  }, [menuOpen])

  if (setupNeeded === true) {
    return (
      <SetupForm
        storageInitialized={storageInitialized}
        onComplete={() => {
          setStorageInitialized(true)
          setSetupNeeded(false)
        }}
      />
    )
  }
  if (!token) return <LoginForm onLogin={handleLogin} initialError={oidcError} />

  const navItems = [
    { id: "dashboard", label: "Dashboard", superadminOnly: false },
    { id: "configure", label: "Configure", superadminOnly: true },
    { id: "config", label: "Rules", superadminOnly: false },
    { id: "aliases", label: "Aliases", superadminOnly: false },
    { id: "blocklists", label: "Blocklists", superadminOnly: false },
    { id: "admin", label: "Logs", superadminOnly: false },
    { id: "ports", label: "Listening", superadminOnly: false },
    { id: "connections", label: "Connections", superadminOnly: false },
    { id: "network", label: "Network", superadminOnly: false },
    { id: "compliance", label: "Compliance", superadminOnly: true },
    { id: "settings", label: t("nav.settings"), superadminOnly: true },
    { id: "raw", label: "Raw", superadminOnly: false },
  ].filter((item) => !item.superadminOnly || user?.role === "superadmin")

  const currentViewLabel =
    view === "metrics" && user?.role === "superadmin"
      ? "Metrics"
      : navItems.find((item) => item.id === view)?.label || "Dashboard"

  return (
    <div className="container-fluid">
      <header className="glass-card header">
        <div className="brand">
          <img
            src="/favicon.svg"
            alt=""
            width={56}
            height={56}
            className="brand-logo"
            style={user?.role === "superadmin" ? { cursor: "pointer" } : undefined}
            onClick={
              user?.role === "superadmin"
                ? () => window.open("/metrics", "_blank", "noopener,noreferrer")
                : undefined
            }
          />
          <div style={{ display: "flex", flexDirection: "column" }}>
            <h1>UFW Management</h1>
            <span style={{ fontSize: "0.75rem", color: "var(--accent-blue-hover)", lineHeight: 1.15 }}>
              (Uncomplicated Firewall)
            </span>
          </div>
          <span className="badge">v{__APP_VERSION__}</span>
          <span className="current-view-pill">{currentViewLabel}</span>
        </div>
        <div className="header-actions">
          <div className="user-tag">{user?.username} ({roleLabel(user?.role || "")})</div>
          {user?.auth_type !== "oidc" && (
            <button type="button" className="btn-logout" onClick={() => setChangePasswordOpen(true)}>
              Change Password
            </button>
          )}
          <button className="btn-logout" onClick={logout}>{t("action.logout")}</button>
          <button
            type="button"
            className={pollingPaused ? "btn-slate" : "hamburger-btn"}
            onClick={() => setPollingPaused((prev) => !prev)}
            aria-label={pollingPaused ? "Resume auto-refresh" : "Pause auto-refresh"}
            title={pollingPaused ? "Paused — click to resume auto-refresh" : "Live — click to pause auto-refresh"}
          >
            {pollingPaused ? "▶" : "⏸"}
          </button>
          <div className="menu-wrapper" ref={menuRef}>
            <button
              type="button"
              className="hamburger-btn"
              aria-label="Menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((prev) => !prev)}
            >
              ☰
            </button>
            {menuOpen && (
              <nav className="menu-dropdown" aria-label="Main navigation">
                {navItems.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={view === item.id ? "menu-item active" : "menu-item"}
                    onClick={() => {
                      setView(item.id)
                      setMenuOpen(false)
                    }}
                  >
                    {item.label}
                  </button>
                ))}
              </nav>
            )}
          </div>
        </div>
      </header>

      {(view === "config" || view === "configure") && showUfwNotice && (
        <aside className="recovery-alert" role="note">
          {t("app.recovery_notice_body")}
        </aside>
      )}
      {recoveryStatus?.unresolved_marker && (
        <aside className="recovery-alert" role="alert" aria-live="assertive">
          <strong>{t("app.manual_recovery_title")}</strong> {t("app.manual_recovery_body")}
        </aside>
      )}

      <main className="dashboard-grid">
        {(view === "dashboard" || (view === "metrics" && user?.role !== "superadmin")) && (
          <OverviewDashboard
            systemInfo={systemInfo}
            diagnostics={diagnostics}
            stats={stats}
            rulesCount={rules.length}
            logSource={logSource}
          />
        )}

        {view === "metrics" && user?.role === "superadmin" && (
          <MetricsPanel
            authHeaders={authHeaders}
            pollingPaused={pollingPaused}
            onBack={() => {
              if (window.location.pathname !== "/") {
                window.history.replaceState(null, "", "/")
              }
              setView("dashboard")
            }}
          />
        )}

        {view === "config" && (
          <Dashboard
            status={status}
            diagnostics={diagnostics}
            rules={rules}
            disabledRules={disabledRules}
            inactiveRules={inactiveRules}
            schedules={schedules}
            rulesHash={rulesHash}
            authHeaders={authHeaders}
            defaults={systemInfo?.ufw?.defaults}
            apps={apps}
            interfaces={interfaces}
            aliases={aliases}
            blocklistFeeds={blocklistsData.feeds}
            blocklistRules={blocklistsData.rules}
            isSuperadmin={user?.role === "superadmin"}
            pollingPaused={pollingPaused}
            apiAction={apiAction}
            onRefresh={fetchData}
          />
        )}

        {view === "aliases" && (
          <AliasesPanel
            aliases={aliases}
            rules={rules}
            rulesHash={rulesHash}
            readOnly={user?.role !== "superadmin"}
            apiJson={apiJson}
            apiAction={apiAction}
          />
        )}

        {view === "blocklists" && (
          <BlocklistsPanel
            feeds={blocklistsData.feeds}
            rules={blocklistsData.rules}
            presets={blocklistPresets}
            apiJson={apiJson}
            onRefresh={fetchData}
            readOnly={user?.role !== "superadmin"}
          />
        )}

        {view === "compliance" && user?.role === "superadmin" && (
          <CompliancePanel token={token} apiJson={apiJson} />
        )}

        {view === "ports" && (
          <PortsPanel
            portsData={portsData}
            defaults={systemInfo?.ufw?.defaults}
            apps={apps}
            interfaces={interfaces}
            onRefresh={async () => {
              const res = await fetch("/api/ports/refresh", {
                method: "POST",
                headers: authHeaders,
              })
              if (res.ok) {
                setPortsData(await res.json())
              }
            }}
            apiAction={apiAction}
          />
        )}

        {view === "connections" && (
          <ConnectionsPanel
            connectionsData={connectionsData}
            defaults={systemInfo?.ufw?.defaults}
            showCounters={showConnectionCounters}
            onToggleCounters={() => setShowConnectionCounters((prev) => !prev)}
            onRefresh={async () => {
              const res = await fetch(
                `/api/connections/refresh?counters=${showConnectionCounters}`,
                {
                  method: "POST",
                  headers: authHeaders,
                }
              )
              if (res.ok) {
                setConnectionsData(await res.json())
              }
            }}
          />
        )}

        {view === "network" && (
          <NetworkPanel
            networkData={networkData}
            onRefresh={async () => {
              const res = await fetch("/api/network/refresh", {
                method: "POST",
                headers: authHeaders,
              })
              if (res.ok) {
                setNetworkData(await res.json())
              }
            }}
          />
        )}

        {view === "admin" && (
          <AdminPanel
            auditLogs={auditLogs}
            fwLogs={fwLogs}
            logSource={logSource}
            logEventFilter={logEventFilter}
            onLogEventFilterChange={setLogEventFilter}
            stats={stats}
            apiAction={apiAction}
          />
        )}

        {view === "configure" && user?.role === "superadmin" && (
          <ConfigurePanel
            status={status}
            diagnostics={diagnostics}
            rules={rules}
            rulesCount={rules.length}
            loggingLevel={loggingLevel}
            defaults={systemInfo?.ufw?.defaults}
            apiAction={apiAction}
          />
        )}

        {view === "settings" && (
          <SettingsPanel
            tgConfig={tgConfig}
            setTgConfig={setTgConfig}
            channels={notifyChannels}
            authHeaders={authHeaders}
            onRefresh={fetchData}
            users={users}
            apiAction={apiAction}
            apiJson={apiJson}
          />
        )}

        {view === "raw" && (
          <RawUfwPanel token={token} apiJson={apiJson} />
        )}

      </main>

      <footer className="footer">{t("app.footer")}</footer>

      <ChangePasswordModal
        isOpen={changePasswordOpen}
        onClose={() => setChangePasswordOpen(false)}
        onSubmit={async (current_password, new_password) => {
          const res = await apiJson("/api/auth/change-password", "POST", {
            current_password,
            new_password,
          })
          if (!res.ok) return res.error || "Failed to change password."
          setChangePasswordOpen(false)
          return null
        }}
      />
    </div>
  )
}

export default App
