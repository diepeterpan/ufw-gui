import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export const en = {
  "language.label": "Language",
  "nav.dashboard": "Dashboard",
  "nav.snapshots": "Snapshots",
  "nav.admin": "Admin",
  "nav.settings": "Settings",
  "action.logout": "Logout",
  "app.recovery_notice_title": "Automatic test and rollback are unavailable.",
  "app.recovery_notice_body":
    "Firewall changes apply immediately; verify each change yourself before applying it. No automatic rollback is provided.",
  "app.manual_recovery_title": "Manual recovery required.",
  "app.manual_recovery_body":
    "An unresolved legacy recovery marker is preserved. Firewall mutations are blocked until an operator inspects and resolves it.",
  "app.footer": "© 2026 UFW Management (Debian/Ubuntu)",
  "alert.action_failed": "Action failed (HTTP {status})",
  "alert.invalid_request": "The request contains invalid values. Check your input and try again.",
  "alert.forbidden": "You are not allowed to perform this action.",
  "alert.unavailable": "The action is unavailable. Check the service and recovery status.",
  "alert.backend_unreachable": "Action failed: the backend could not be reached.",
  "alert.test_active":
    "Cannot modify firewall rules while a test is active. Please confirm or wait for rollback.",
  "role.superadmin": "superadmin",
  "role.admin": "admin",
  "login.title": "UFW Management Login",
  "login.username": "Username",
  "login.password": "Password",
  "login.submit": "Login",
  "login.failed": "Login failed",
  "login.connection_failed": "Unable to complete sign-in. Check the connection and try again.",
  "setup.title": "UFW Management Setup",
  "setup.hint":
    "Use the separate setup token configured on the server over a trusted HTTPS connection.",
  "setup.username": "Username",
  "setup.password": "Password (at least 12 characters; at most 72 UTF-8 bytes)",
  "setup.token": "Setup token",
  "setup.submit": "Create Admin",
  "setup.submitting": "Creating administrator…",
  "setup.error_https":
    "Setup requires HTTPS. Open the dashboard through your trusted HTTPS proxy.",
  "setup.error_password":
    "Password must have at least 12 characters and at most 72 UTF-8 bytes.",
  "setup.error_unavailable":
    "Setup is unavailable. Check the server configuration and storage.",
  "setup.error_forbidden": "Setup authorization failed. Check the setup token.",
  "setup.error_generic":
    "Could not create the administrator. Check the username and password.",
  "setup.error_network":
    "Could not contact the server. Check your connection and try again.",
  "dashboard.rules_tab": "Global Rules",
  "dashboard.drops_tab": "Live Drops",
  "ufw.title": "UFW Status",
  "ufw.running": "running",
  "ufw.inactive": "inactive",
  "ufw.unavailable": "unavailable",
  "ufw.loading": "loading",
  "ufw.enable": "Enable UFW",
  "ufw.disable": "Disable UFW",
  "ufw.resolve_first": "Resolve the UFW connection problem first",
  "ufw.unavailable_default": "The backend could not read the host firewall.",
  "ufw.error_ufw_command_failed": "The UFW status command failed.",
  "ufw.error_ufw_command_unavailable": "The UFW command is unavailable in the container.",
  "ufw.error_ufw_status_unrecognized": "The UFW status output could not be recognized.",
  "diag.ufw_binary_missing":
    "The ufw binary is missing from the container image; use an official image built after 1.6.3 or rebuild from this repository.",
  "diag.ufw_config_missing":
    "The host /etc/ufw directory is not mounted. Add the volume '/etc/ufw:/etc/ufw' and restart the container.",
  "diag.ufw_config_not_mountpoint":
    "/etc/ufw exists in the container but is not a mount point. Check the volume entry in docker-compose.yml.",
  "diag.net_admin_missing":
    "The container process lacks NET_ADMIN. Add NET_ADMIN under cap_add in docker-compose.yml and recreate the container.",
  "diag.ipv6_kernel_disabled":
    "/etc/default/ufw has IPV6=yes, but IPv6 is disabled in the kernel. Enabling UFW may fail unless IPV6=no is set or IPv6 is enabled on the host.",
  "diag.ip6tables_missing":
    "/etc/default/ufw has IPV6=yes, but ip6tables is missing from the container image.",
  "diag.unknown": "An integration check failed. Review the server diagnostics.",
  "quick.title": "Quick Actions",
  "quick.port_proto": "Port & Protocol",
  "quick.any": "Any",
  "quick.target": "Target IP / Subnet (Optional)",
  "quick.target_placeholder": "192.168.1.0/24 or Any",
  "quick.allow": "Allow",
  "quick.deny": "Deny",
  "quick.quick_ban": "Quick Ban IP Address",
  "quick.ban": "Ban IP",
  "rules.title": "Active Firewall Rules",
  "rules.id": "ID",
  "rules.to": "To (Port/Target)",
  "rules.action": "Action",
  "rules.from": "From (IP/Source)",
  "rules.manage": "Manage",
  "rules.delete": "Delete",
  "rules.empty": "No rules configured",
  "drops.title": "Live UFW Blocks",
  "drops.time": "Time",
  "drops.source": "Source IP",
  "drops.proto": "Proto",
  "drops.port": "Port",
  "drops.action": "Action",
  "drops.ban": "Ban IP",
  "drops.empty": "No matching records found in logs. Ensure UFW logging is ON.",
  "stats.title": "Attack Statistics (Last 24h)",
  "admin.audit_title": "Audit Logs",
  "admin.time": "Time",
  "admin.user": "User",
  "admin.action": "Action",
  "admin.details": "Details",
  "admin.no_logs": "No logs",
  "admin.users_title": "User Management",
  "admin.user_placeholder": "User",
  "admin.pass_placeholder": "Pass",
  "admin.add": "+ Add",
  "settings.title": "Settings",
  "settings.token_label": "Telegram Bot Token",
  "settings.token_configured":
    "A token is configured. Leave this blank to keep it unchanged, or enter a replacement. The saved token is never returned by the API.",
  "settings.token_missing":
    "No token is configured. Enter one to enable Telegram alerts.",
  "settings.token_placeholder_keep": "Leave blank to keep current token",
  "settings.token_placeholder_new": "Telegram bot token",
  "settings.chat_id": "Telegram Chat ID",
  "settings.chat_placeholder": "Chat ID",
  "settings.save": "Save Settings",
  "snapshots.title": "Snapshots (Manual Review Only)",
  "snapshots.notice":
    "Snapshot creation and restore are disabled. Existing snapshots are retained for manual inspection.",
  "snapshots.empty": "No snapshots are available for manual review.",
  "common.add": "Add",
  "common.save": "Save",
  "common.cancel": "Cancel",
  "common.edit": "Edit",
  "common.delete": "Delete",
  "common.reset": "Reset",
  "common.readonly": "Read-only",
  "blocklists.title": "Curated Blocklists",
  "blocklists.empty": "No blocklist feeds configured yet. Add a curated threat feed or custom IP/CIDR URL.",
  "compliance.title": "Audit & Compliance",
  "compliance.refresh": "Refresh",
  "compliance.generate_pdf": "Generate & Download PDF",
} as const;

export type MessageKey = keyof typeof en;
type Dictionary = Record<MessageKey, string>;

export const LANGUAGES = [
  { id: "en", label: "English" },
] as const;

export type Language = (typeof LANGUAGES)[number]["id"];

const dictionaries: Record<Language, Dictionary> = {
  en,
};

const STORAGE_KEY = "ufw_language";

export function detectLanguage(
  _storage: Pick<Storage, "getItem"> | null,
  _browserLanguage: string,
): Language {
  return "en";
}

function detectBrowserLanguage(): Language {
  if (typeof window === "undefined") return "en";
  try {
    return detectLanguage(window.localStorage, window.navigator.language);
  } catch {
    // Accessing the localStorage property itself may throw in opaque origins.
    return detectLanguage(null, window.navigator.language);
  }
}

function persistLanguage(language: Language): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, language);
  } catch {
    // The active React state remains usable for this page session.
  }
}

function interpolate(
  template: string,
  values?: Record<string, string | number>,
): string {
  if (!values) return template;
  return template.replace(/\{(\w+)\}/g, (match, name) => {
    return Object.prototype.hasOwnProperty.call(values, name)
      ? String(values[name])
      : match;
  });
}

interface I18nValue {
  language: Language;
  setLanguage: (language: Language) => void;
  t: (key: MessageKey, values?: Record<string, string | number>) => string;
  roleLabel: (role: string) => string;
}

const I18nContext = createContext<I18nValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [language, setLanguageState] = useState<Language>(detectBrowserLanguage);

  useEffect(() => {
    document.documentElement.lang = language;
    persistLanguage(language);
  }, [language]);

  const setLanguage = useCallback((next: Language) => {
    setLanguageState(next);
  }, []);

  const t = useCallback(
    (key: MessageKey, values?: Record<string, string | number>) =>
      interpolate(dictionaries[language][key] ?? en[key], values),
    [language],
  );

  const roleLabel = useCallback(
    (role: string) => {
      const key = `role.${role}` as MessageKey;
      return key in en ? t(key) : role;
    },
    [t],
  );

  const value = useMemo(
    () => ({ language, setLanguage, t, roleLabel }),
    [language, roleLabel, setLanguage, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const context = useContext(I18nContext);
  if (!context) {
    throw new Error("useI18n must be used inside I18nProvider");
  }
  return context;
}
