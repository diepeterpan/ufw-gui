import { useState } from "react";
import { useI18n } from "../i18n";
import UserModal, { type UserFormData } from "./UserModal";

interface SettingsPanelProps {
  tgConfig: any;
  setTgConfig: (config: any) => void;
  users: any[];
  apiAction: (url: string, method: string, body?: any) => void;
  apiJson: (url: string, method: string, body?: any) => Promise<{ ok: boolean; error?: string }>;
}

function SettingsPanel({
  tgConfig,
  setTgConfig,
  users,
  apiAction,
  apiJson,
}: SettingsPanelProps) {
  const { t, roleLabel } = useI18n();
  const [tgMessage, setTgMessage] = useState<{ type: "error" | "success"; text: string } | null>(
    null
  );
  const [notifyMessage, setNotifyMessage] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [userModalMode, setUserModalMode] = useState<"add" | "edit">("add");
  const [editingUser, setEditingUser] = useState<
    { username: string; role: "admin" | "superadmin" } | undefined
  >(undefined);
  const [confirmDeleteUser, setConfirmDeleteUser] = useState<any | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const superadminCount = users.filter((u: any) => u.role === "superadmin").length;

  const openAddUserModal = () => {
    setUserModalMode("add");
    setEditingUser(undefined);
    setUserModalOpen(true);
  };

  const openEditUserModal = (u: any) => {
    setUserModalMode("edit");
    setEditingUser({
      username: u.username,
      role: u.role === "superadmin" ? "superadmin" : "admin",
    });
    setUserModalOpen(true);
  };

  const handleUserModalSubmit = async (data: UserFormData): Promise<string | null> => {
    if (userModalMode === "add") {
      const res = await apiJson("/api/users", "POST", {
        username: data.username,
        password: data.password,
        role: data.role,
      });
      if (!res.ok) return res.error || "Failed to add user.";
      setUserModalOpen(false);
      return null;
    }

    const body: { role?: string; password?: string } = { role: data.role };
    if (data.password) {
      body.password = data.password;
    }
    const res = await apiJson(`/api/users/${encodeURIComponent(data.username)}`, "PUT", body);
    if (!res.ok) return res.error || "Failed to update user.";
    setUserModalOpen(false);
    return null;
  };

  const handleSaveTelegram = () => {
    if (
      tgConfig.tg_enabled &&
      ((!tgConfig.tg_token && !tgConfig.tg_token_configured) || !String(tgConfig.tg_chat_id || "").trim())
    ) {
      setTgMessage({
        type: "error",
        text: "Please enter both a Bot Token and Chat ID before enabling Telegram.",
      });
      return;
    }
    setTgMessage(null);
    setDirty(false);
    apiAction("/api/settings", "POST", tgConfig);
    setTgMessage({ type: "success", text: "Telegram settings saved." });
  };

  const handleTestTelegram = async () => {
    setTgMessage(null);
    const token = localStorage.getItem("ufw_token");
    try {
      const res = await fetch("/api/settings/test-telegram", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(tgConfig),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setTgMessage({
          type: "error",
          text: data.detail || "Failed to send test Telegram message.",
        });
        return;
      }
      setTgMessage({
        type: "success",
        text: dirty
          ? "Test Telegram message sent (remember to click Save to persist your changes)."
          : "Test Telegram message sent.",
      });
    } catch {
      setTgMessage({
        type: "error",
        text: "Could not reach the server to test Telegram.",
      });
    }
  };

  return (
    <div className="wide-pane">
      <section className="glass-card">
        <div className="ufw-status-row" style={{ marginBottom: "10px" }}>
          <h2 style={{ margin: 0 }}>Users</h2>
          <button type="button" className="btn-primary" onClick={openAddUserModal}>
            Add
          </button>
        </div>
        <div className="table-container" style={{ marginTop: "6px", maxHeight: "300px" }}>
          <table className="log-table">
            <thead>
              <tr>
                <th>Username</th>
                <th>Role</th>
                <th>Manage</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u: any) => (
                <tr key={u.username}>
                  <td>{u.username}</td>
                  <td>{roleLabel(u.role)}</td>
                  <td>
                    <div className="rule-actions">
                      <button
                        type="button"
                        className="btn-mini-edit"
                        onClick={() => openEditUserModal(u)}
                      >
                        Edit
                      </button>
                      {u.role !== "superadmin" && (
                        <button
                          type="button"
                          className="btn-mini-ban"
                          onClick={() => {
                            setDeleteError(null);
                            setConfirmDeleteUser(u);
                          }}
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {users.length === 0 && (
                <tr>
                  <td colSpan={3} className="empty">
                    No users found
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: "14px" }}>
      <section className="glass-card">
        <h2>Telegram</h2>
        <div className="add-form-col">
          <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer", marginBottom: "6px" }}>
            <input
              type="checkbox"
              checked={Boolean(tgConfig.tg_enabled)}
              onChange={(e) => {
                setTgConfig({ ...tgConfig, tg_enabled: e.target.checked });
                setDirty(true);
              }}
              style={{ width: "auto" }}
            />
            <span>Enable</span>
          </label>

          <label>Bot Token</label>
          <p role="note" style={{ margin: "0 0 4px", fontSize: "0.85em", color: "var(--text-muted)" }}>
            {tgConfig.tg_token_configured
              ? t("settings.token_configured")
              : t("settings.token_missing")}
          </p>
          <input
            value={tgConfig.tg_token}
            onChange={(e) => {
              setTgConfig({ ...tgConfig, tg_token: e.target.value });
              setDirty(true);
            }}
            placeholder={
              tgConfig.tg_token_configured
                ? t("settings.token_placeholder_keep")
                : t("settings.token_placeholder_new")
            }
            style={{ maxWidth: "420px" }}
          />
          <label>Chat ID</label>
          <input
            value={tgConfig.tg_chat_id}
            onChange={(e) => {
              setTgConfig({ ...tgConfig, tg_chat_id: e.target.value });
              setDirty(true);
            }}
            placeholder={t("settings.chat_placeholder")}
            style={{ maxWidth: "240px" }}
          />

          {tgMessage && (
            <p
              className={tgMessage.type === "error" ? "auth-error" : "recovery-notice"}
              role="alert"
              style={{ textAlign: "left", marginTop: "6px" }}
            >
              {tgMessage.text}
            </p>
          )}

          <div style={{ display: "flex", gap: "10px", marginTop: "10px" }}>
            <button type="button" className="btn-primary" onClick={handleSaveTelegram}>
              Save
            </button>
            <button type="button" className="btn-slate" onClick={handleTestTelegram}>
              Test
            </button>
          </div>
        </div>
      </section>

      <section className="glass-card">
        <h2>Notifications</h2>
        <div className="add-form-col" style={{ gap: "14px" }}>
          <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={tgConfig.notify_audit !== undefined ? Boolean(tgConfig.notify_audit) : true}
              onChange={(e) => setTgConfig({ ...tgConfig, notify_audit: e.target.checked })}
              style={{ width: "auto" }}
            />
            <span>Audit</span>
          </label>

          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer", margin: 0 }}>
              <input
                type="checkbox"
                checked={Boolean(tgConfig.notify_intrusion)}
                onChange={(e) => setTgConfig({ ...tgConfig, notify_intrusion: e.target.checked })}
                style={{ width: "auto" }}
              />
              <span>Intrusion</span>
            </label>
            <input
              type="number"
              className="toolbar-control"
              min={1}
              max={10000}
              value={tgConfig.intrusion_threshold_pct ?? 25}
              onChange={(e) =>
                setTgConfig({ ...tgConfig, intrusion_threshold_pct: Number(e.target.value) || 25 })
              }
              style={{ width: "80px" }}
            />
            <span style={{ fontSize: "0.9em", color: "var(--text-muted)" }}>% increase in firewall blocks p/m</span>
          </div>

          {notifyMessage && (
            <p className="recovery-notice" role="status" style={{ textAlign: "left", margin: 0 }}>
              {notifyMessage}
            </p>
          )}

          <div style={{ marginTop: "6px" }}>
            <button
              type="button"
              className="btn-primary"
              onClick={() => {
                apiAction("/api/settings", "POST", tgConfig);
                setNotifyMessage("Notification settings saved.");
              }}
            >
              Save
            </button>
          </div>
        </div>
      </section>
      </div>

      <UserModal
        isOpen={userModalOpen}
        mode={userModalMode}
        initialData={editingUser}
        superadminCount={superadminCount}
        onClose={() => setUserModalOpen(false)}
        onSubmit={handleUserModalSubmit}
      />

      {confirmDeleteUser && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteUser(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete User</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteUser(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            {deleteError && (
              <p className="auth-error" role="alert" style={{ textAlign: "left" }}>
                {deleteError}
              </p>
            )}
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Are you sure you want to delete user{" "}
              <strong>{confirmDeleteUser.username}</strong>?
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDeleteUser(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={async () => {
                  const res = await apiJson(
                    `/api/users/${encodeURIComponent(confirmDeleteUser.username)}`,
                    "DELETE"
                  );
                  if (!res.ok) {
                    setDeleteError(res.error || "Failed to delete user.");
                    return;
                  }
                  setConfirmDeleteUser(null);
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default SettingsPanel;
