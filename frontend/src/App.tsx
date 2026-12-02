import { useState, useEffect, useRef } from "react"
import "./App.css"
import SetupForm from "./components/SetupForm"
import LoginForm from "./components/LoginForm"
import OverviewDashboard from "./components/OverviewDashboard"
import Dashboard from "./components/Dashboard"
import AdminPanel from "./components/AdminPanel"
import ConfigurePanel from "./components/ConfigurePanel"
import PortsPanel from "./components/PortsPanel"
import SettingsPanel from "./components/SettingsPanel"
import ChangePasswordModal from "./components/ChangePasswordModal"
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
  const [token, setToken] = useState(readAuthToken)
  const [user, setUser] = useState<any>(null)
  const [setupNeeded, setSetupNeeded] = useState<boolean | null>(null)
  const [storageInitialized, setStorageInitialized] = useState<boolean>(true)
  const [view, setView] = useState("dashboard")
  const [menuOpen, setMenuOpen] = useState(false)
  const [changePasswordOpen, setChangePasswordOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement | null>(null)
  const [showUfwNotice, setShowUfwNotice] = useState(false)
  const [systemInfo, setSystemInfo] = useState<any>(null)

  // Dashboard state
  const [status, setStatus] = useState<any>(null)
  const [diagnostics, setDiagnostics] = useState<any>(null)
  const [rules, setRules] = useState<any[]>([])
  const [apps, setApps] = useState<string[]>([])
  const [interfaces, setInterfaces] = useState<string[]>([])
  const [fwLogs, setFwLogs] = useState<any[]>([])
  const [logSource, setLogSource] = useState<string>("none")
  const [loggingLevel, setLoggingLevel] = useState<string>("off")
  const [logEventFilter, setLogEventFilter] = useState<string>("blocks")
  const [stats, setStats] = useState<any[]>([])
  const [apiLoading, setApiLoading] = useState(false)
  const [recoveryStatus, setRecoveryStatus] = useState<any>(null)
  const [portsData, setPortsData] = useState<any>(null)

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

  const authHeaders = { "Authorization": "Bearer " + token, "Content-Type": "application/json" }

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
    writeAuthToken(newToken)
    setToken(newToken)
  }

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

  const apiAction = async (url: string, method: string, body?: any) => {
    setApiLoading(true)
    try {
      const res = await fetch(url, { method, headers: authHeaders, body: body ? JSON.stringify(body) : null })
      if (res.ok) {
        fetchData()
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
        alert(t("app.manual_recovery_body"))
      } else if (res.status === 400) {
        alert(t("alert.invalid_request"))
      } else if (res.status === 403) {
        alert(t("alert.forbidden"))
      } else if (res.status === 503) {
        alert(t("alert.unavailable"))
      } else {
        alert(t("alert.action_failed", { status: res.status }))
      }
    } catch {
      alert(t("alert.backend_unreachable"))
    } finally {
      setApiLoading(false)
    }
  }

  const apiJson = async (
    url: string,
    method: string,
    body?: any
  ): Promise<{ ok: boolean; error?: string }> => {
    try {
      const res = await fetch(url, {
        method,
        headers: authHeaders,
        body: body !== undefined ? JSON.stringify(body) : null,
      })
      if (res.ok) {
        fetchData()
        return { ok: true }
      }
      const data = await res.json().catch(() => ({}))
      const detail =
        typeof data?.detail === "string"
          ? data.detail
          : `Request failed (HTTP ${res.status})`
      return { ok: false, error: detail }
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
    if (!token || !user) return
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
      setRecoveryStatus(await f("/api/reload/status"))
      setStatus(await f("/api/status"))
      setDiagnostics(await f("/api/diagnostics"))

      if (view === "dashboard") {
        setSystemInfo(await f("/api/system-info"))
        setRules((await f("/api/rules")).rules || [])
        const logsRes = await f("/api/logs")
        setLogSource(logsRes.source || "none")
        setStats((await f("/api/stats")).hourly || [])
      }

      if (view === "config") {
        setRules((await f("/api/rules")).rules || [])
        setApps((await f("/api/apps")).apps || [])
        setInterfaces((await f("/api/interfaces")).interfaces || [])
      }

      if (view === "ports") {
        setPortsData(await f("/api/ports"))
        setApps((await f("/api/apps")).apps || [])
        setInterfaces((await f("/api/interfaces")).interfaces || [])
      }

      if (view === "admin") {
        setAuditLogs((await f("/api/audit-logs")).logs || [])
        const logsRes = await f(`/api/logs?event_filter=${encodeURIComponent(logEventFilter)}`)
        setFwLogs(logsRes.logs || [])
        setLogSource(logsRes.source || "none")
      }

      if (view === "configure" && user.role === "superadmin") {
        setSystemInfo(await f("/api/system-info"))
        setRules((await f("/api/rules")).rules || [])
        const logStatus = await f("/api/logging")
        setLoggingLevel(logStatus.level || "off")
      }

      if (view === "settings" && user.role === "superadmin") {
        const uData = await f("/api/users")
        setUsers(Array.isArray(uData) ? uData : [])
        const settings = await f("/api/settings")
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
    } catch (e) { console.error(e) }
  }

  useEffect(() => { checkSetup() }, [])
  useEffect(() => { if (token) fetchProfile() }, [token])
  useEffect(() => {
    if (token && user) {
      fetchData()
      if (view === "settings") return
      const interval = setInterval(fetchData, 5000)
      return () => clearInterval(interval)
    }
  }, [token, user, view, logEventFilter])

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
  if (!token) return <LoginForm onLogin={handleLogin} />

  const navItems = [
    { id: "dashboard", label: "Dashboard", superadminOnly: false },
    { id: "configure", label: "Configure", superadminOnly: true },
    { id: "config", label: "Rules", superadminOnly: false },
    { id: "admin", label: "Logs", superadminOnly: false },
    { id: "ports", label: "Listening", superadminOnly: false },
    { id: "settings", label: t("nav.settings"), superadminOnly: true },
  ].filter((item) => !item.superadminOnly || user?.role === "superadmin")

  const currentViewLabel =
    navItems.find((item) => item.id === view)?.label || "Dashboard"

  return (
    <div className="container-fluid">
      <header className="glass-card header">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={56} height={56} className="brand-logo" />
          <h1>UFW Administration</h1>
          <span className="badge">v{__APP_VERSION__}</span>
          <span className="current-view-pill">{currentViewLabel}</span>
        </div>
        <div className="header-actions">
          <div className="user-tag">{user?.username} ({roleLabel(user?.role || "")})</div>
          <button type="button" className="btn-logout" onClick={() => setChangePasswordOpen(true)}>
            Change Password
          </button>
          <button className="btn-logout" onClick={logout}>{t("action.logout")}</button>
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
        {view === "dashboard" && (
          <OverviewDashboard
            systemInfo={systemInfo}
            diagnostics={diagnostics}
            stats={stats}
            rulesCount={rules.length}
            logSource={logSource}
          />
        )}

        {view === "config" && (
          <Dashboard
            status={status}
            diagnostics={diagnostics}
            rules={rules}
            apps={apps}
            interfaces={interfaces}
            isSuperadmin={user?.role === "superadmin"}
            apiAction={apiAction}
          />
        )}

        {view === "ports" && (
          <PortsPanel
            portsData={portsData}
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
            users={users}
            apiAction={apiAction}
            apiJson={apiJson}
          />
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
