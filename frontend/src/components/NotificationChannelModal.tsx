import { useEffect, useState } from "react";

export type ChannelType =
  | "telegram"
  | "ntfy"
  | "slack"
  | "discord"
  | "email"
  | "webhook"
  | "custom";

export interface NotificationChannelItem {
  id?: string;
  name: string;
  type: ChannelType;
  enabled: boolean;
  config: Record<string, any>;
  events: {
    audit: boolean;
    intrusion: boolean;
  };
}

interface NotificationChannelModalProps {
  isOpen: boolean;
  mode: "add" | "edit";
  initialData?: NotificationChannelItem;
  onClose: () => void;
  onSubmit: (data: NotificationChannelItem) => Promise<string | null>;
  onTestDraft: (data: NotificationChannelItem) => Promise<{ ok: boolean; message: string }>;
}

const CHANNEL_LABELS: Record<ChannelType, string> = {
  telegram: "Telegram",
  ntfy: "ntfy",
  slack: "Slack",
  discord: "Discord",
  email: "Email (SMTP)",
  webhook: "Generic Webhook",
  custom: "Custom Apprise URL",
};

function NotificationChannelModal({
  isOpen,
  mode,
  initialData,
  onClose,
  onSubmit,
  onTestDraft,
}: NotificationChannelModalProps) {
  const [name, setName] = useState("");
  const [type, setType] = useState<ChannelType>("telegram");
  const [enabled, setEnabled] = useState(true);
  const [config, setConfig] = useState<Record<string, any>>({});
  const [audit, setAudit] = useState(true);
  const [intrusion, setIntrusion] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    setError(null);
    setTestResult(null);
    setBusy(false);
    if (mode === "edit" && initialData) {
      setName(initialData.name || "");
      setType((initialData.type as ChannelType) || "telegram");
      setEnabled(Boolean(initialData.enabled));
      setConfig({ ...(initialData.config || {}) });
      setAudit(initialData.events?.audit !== false);
      setIntrusion(initialData.events?.intrusion !== false);
    } else {
      setName("");
      setType("telegram");
      setEnabled(true);
      setConfig({});
      setAudit(true);
      setIntrusion(true);
    }
  }, [isOpen, mode, initialData]);

  if (!isOpen) return null;

  const setField = (key: string, val: any) => {
    setConfig((prev) => ({ ...prev, [key]: val }));
  };

  const buildPayload = (): NotificationChannelItem => ({
    id: initialData?.id,
    name: name.trim() || CHANNEL_LABELS[type],
    type,
    enabled,
    config,
    events: { audit, intrusion },
  });

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const err = await onSubmit(buildPayload());
      if (err) setError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async () => {
    setError(null);
    setTestResult(null);
    setBusy(true);
    try {
      const res = await onTestDraft(buildPayload());
      setTestResult(res);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" style={{ maxWidth: "520px" }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{mode === "add" ? "Add Notification Channel" : "Edit Notification Channel"}</h3>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>

        <form className="add-form-col" onSubmit={handleSubmit}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
            <div className="add-form-col">
              <label>Provider</label>
              <select
                value={type}
                disabled={mode === "edit"}
                onChange={(e) => {
                  setType(e.target.value as ChannelType);
                  setConfig({});
                }}
              >
                {Object.entries(CHANNEL_LABELS).map(([val, label]) => (
                  <option key={val} value={val}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            <div className="add-form-col">
              <label>Name</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={CHANNEL_LABELS[type]}
                maxLength={80}
              />
            </div>
          </div>

          {type === "telegram" && (
            <>
              <label>Bot Token</label>
              <input
                value={config.bot_token || ""}
                onChange={(e) => setField("bot_token", e.target.value)}
                placeholder={
                  config.bot_token_configured ? "Configured (leave blank to keep)" : "123456:ABC-DEF..."
                }
              />
              <label>Chat ID</label>
              <input
                value={config.chat_id || ""}
                onChange={(e) => setField("chat_id", e.target.value)}
                placeholder="-1001234567890"
              />
            </>
          )}

          {type === "ntfy" && (
            <>
              <label>Server URL</label>
              <input
                value={config.server_url ?? "https://ntfy.sh"}
                onChange={(e) => setField("server_url", e.target.value)}
                placeholder="https://ntfy.sh"
              />
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                <div className="add-form-col">
                  <label>Topic</label>
                  <input
                    value={config.topic || ""}
                    onChange={(e) => setField("topic", e.target.value)}
                    placeholder="ufw-alerts"
                  />
                </div>
                <div className="add-form-col">
                  <label>Priority</label>
                  <select
                    value={config.priority || "default"}
                    onChange={(e) => setField("priority", e.target.value)}
                  >
                    <option value="min">Min</option>
                    <option value="low">Low</option>
                    <option value="default">Default</option>
                    <option value="high">High</option>
                    <option value="urgent">Urgent</option>
                  </select>
                </div>
              </div>
              <label>Access Token (optional)</label>
              <input
                value={config.token || ""}
                onChange={(e) => setField("token", e.target.value)}
                placeholder={config.token_configured ? "Configured (leave blank to keep)" : "tk_..."}
              />
            </>
          )}

          {(type === "slack" || type === "discord") && (
            <>
              <label>{type === "slack" ? "Slack Incoming Webhook URL" : "Discord Webhook URL"}</label>
              <input
                value={config.webhook_url || ""}
                onChange={(e) => setField("webhook_url", e.target.value)}
                placeholder={
                  config.webhook_url_configured
                    ? "Configured (leave blank to keep)"
                    : type === "slack"
                      ? "https://hooks.slack.com/services/T.../B.../..."
                      : "https://discord.com/api/webhooks/..."
                }
              />
            </>
          )}

          {type === "email" && (
            <>
              <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>SMTP Host</label>
                  <input
                    value={config.smtp_host || ""}
                    onChange={(e) => setField("smtp_host", e.target.value)}
                    placeholder="smtp.example.com"
                  />
                </div>
                <div className="add-form-col">
                  <label>Port</label>
                  <input
                    value={config.smtp_port ?? "587"}
                    onChange={(e) => setField("smtp_port", e.target.value)}
                    placeholder="587"
                  />
                </div>
                <div className="add-form-col">
                  <label>Security</label>
                  <select
                    value={config.security || "starttls"}
                    onChange={(e) => setField("security", e.target.value)}
                  >
                    <option value="starttls">STARTTLS</option>
                    <option value="tls">TLS/SSL</option>
                    <option value="none">None</option>
                  </select>
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>Username</label>
                  <input
                    value={config.username || ""}
                    onChange={(e) => setField("username", e.target.value)}
                    placeholder="alerts@example.com"
                  />
                </div>
                <div className="add-form-col">
                  <label>Password</label>
                  <input
                    type="password"
                    value={config.password || ""}
                    onChange={(e) => setField("password", e.target.value)}
                    placeholder={config.password_configured ? "Configured (blank to keep)" : "App password"}
                  />
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>From Email</label>
                  <input
                    value={config.from_email || ""}
                    onChange={(e) => setField("from_email", e.target.value)}
                    placeholder="ufw@example.com"
                  />
                </div>
                <div className="add-form-col">
                  <label>To Email</label>
                  <input
                    value={config.to_email || ""}
                    onChange={(e) => setField("to_email", e.target.value)}
                    placeholder="admin@example.com"
                  />
                </div>
              </div>
            </>
          )}

          {type === "webhook" && (
            <>
              <label>Webhook URL (http/https)</label>
              <input
                value={config.webhook_url || ""}
                onChange={(e) => setField("webhook_url", e.target.value)}
                placeholder={
                  config.webhook_url_configured
                    ? "Configured (leave blank to keep)"
                    : "https://example.com/hook"
                }
              />
              <label>Authorization Header / Bearer Token (optional)</label>
              <input
                value={config.token || ""}
                onChange={(e) => setField("token", e.target.value)}
                placeholder={config.token_configured ? "Configured (leave blank to keep)" : "Bearer ..."}
              />
            </>
          )}

          {type === "custom" && (
            <>
              <label>Apprise URL</label>
              <input
                value={config.apprise_url || ""}
                onChange={(e) => setField("apprise_url", e.target.value)}
                placeholder={
                  config.apprise_url_configured
                    ? "Configured (leave blank to keep)"
                    : "gotify://hostname/token"
                }
              />
            </>
          )}

          <div style={{ display: "flex", gap: "16px", flexWrap: "wrap", marginTop: "6px" }}>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                style={{ width: "auto" }}
              />
              <span>Enabled</span>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={audit}
                onChange={(e) => setAudit(e.target.checked)}
                style={{ width: "auto" }}
              />
              <span>Audit</span>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={intrusion}
                onChange={(e) => setIntrusion(e.target.checked)}
                style={{ width: "auto" }}
              />
              <span>Intrusion</span>
            </label>
          </div>

          {error && (
            <p className="auth-error" role="alert" style={{ margin: 0, textAlign: "left" }}>
              {error}
            </p>
          )}
          {testResult && (
            <p
              className={testResult.ok ? "recovery-notice" : "auth-error"}
              role="status"
              style={{ margin: 0, textAlign: "left" }}
            >
              {testResult.message}
            </p>
          )}

          <div className="modal-actions">
            <button type="button" className="btn-slate" disabled={busy} onClick={handleTest}>
              Test
            </button>
            <button type="button" className="btn-slate" disabled={busy} onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={busy}>
              Save
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default NotificationChannelModal;
