import { useState } from "react";
import { useI18n } from "../i18n";
import NotificationChannelModal, { type NotificationChannelItem } from "./NotificationChannelModal";
import UserModal, { type UserFormData } from "./UserModal";

interface SettingsPanelProps {
  tgConfig: any;
  setTgConfig: (config: any) => void;
  channels?: NotificationChannelItem[];
  authHeaders?: Record<string, string>;
  onRefresh?: () => void;
  users: any[];
  apiAction: (url: string, method: string, body?: any) => void;
  apiJson: (url: string, method: string, body?: any) => Promise<{ ok: boolean; error?: string }>;
}

function SettingsPanel({
  tgConfig,
  setTgConfig,
  channels = [],
  authHeaders,
  onRefresh,
  users,
  apiAction,
  apiJson,
}: SettingsPanelProps) {
  const { t, roleLabel } = useI18n();
  const [notifyMessage, setNotifyMessage] = useState<string | null>(null);
  const [channelNotice, setChannelNotice] = useState<{ type: "error" | "success"; text: string } | null>(
    null
  );
  const [channelModalOpen, setChannelModalOpen] = useState(false);
  const [channelModalMode, setChannelModalMode] = useState<"add" | "edit">("add");
  const [editingChannel, setEditingChannel] = useState<NotificationChannelItem | undefined>(undefined);
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [userModalMode, setUserModalMode] = useState<"add" | "edit">("add");
  const [editingUser, setEditingUser] = useState<
    { username: string; role: "admin" | "superadmin"; auth_type?: "local" | "oidc" } | undefined
  >(undefined);
  const [confirmDeleteUser, setConfirmDeleteUser] = useState<any | null>(null);
  const [confirmDeleteChannel, setConfirmDeleteChannel] = useState<NotificationChannelItem | null>(null);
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
      auth_type: u.auth_type === "oidc" ? "oidc" : "local",
    });
    setUserModalOpen(true);
  };

  const handleUserModalSubmit = async (data: UserFormData): Promise<string | null> => {
    if (userModalMode === "add") {
      const res = await apiJson("/api/users", "POST", {
        username: data.username,
        password: data.auth_type === "local" ? data.password : "",
        role: data.role,
        auth_type: data.auth_type,
      });
      if (!res.ok) return res.error || "Failed to add user.";
      setUserModalOpen(false);
      return null;
    }

    const body: { role?: string; password?: string; auth_type?: string } = {
      role: data.role,
      auth_type: data.auth_type,
    };
    if (data.auth_type === "local" && data.password) {
      body.password = data.password;
    }
    const res = await apiJson(`/api/users/${encodeURIComponent(data.username)}`, "PUT", body);
    if (!res.ok) return res.error || "Failed to update user.";
    setUserModalOpen(false);
    return null;
  };

  const handleChannelSubmit = async (data: NotificationChannelItem): Promise<string | null> => {
    const url =
      channelModalMode === "add"
        ? "/api/notifications/channels"
        : `/api/notifications/channels/${encodeURIComponent(data.id || "")}`;
    const method = channelModalMode === "add" ? "POST" : "PUT";
    const res = await apiJson(url, method, data);
    if (!res.ok) return res.error || "Failed to save notification channel.";
    setChannelModalOpen(false);
    setChannelNotice({ type: "success", text: `Saved channel "${data.name}".` });
    onRefresh?.();
    return null;
  };

  const handleTestDraftChannel = async (
    data: NotificationChannelItem
  ): Promise<{ ok: boolean; message: string }> => {
    try {
      const res = await fetch("/api/notifications/test-draft", {
        method: "POST",
        headers: authHeaders || { "Content-Type": "application/json" },
        body: JSON.stringify(data),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { ok: false, message: String(body?.detail || `Test failed (HTTP ${res.status})`) };
      }
      return { ok: true, message: String(body?.message || "Test notification sent.") };
    } catch {
      return { ok: false, message: "Backend unreachable." };
    }
  };

  const handleTestSavedChannel = async (ch: NotificationChannelItem) => {
    setChannelNotice(null);
    try {
      const res = await fetch(`/api/notifications/channels/${encodeURIComponent(ch.id || "")}/test`, {
        method: "POST",
        headers: authHeaders || { "Content-Type": "application/json" },
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setChannelNotice({
          type: "error",
          text: String(body?.detail || `Test failed (HTTP ${res.status})`),
        });
        return;
      }
      setChannelNotice({ type: "success", text: String(body?.message || `Test sent to ${ch.name}.`) });
    } catch {
      setChannelNotice({ type: "error", text: "Backend unreachable." });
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
                <th>Auth Type</th>
                <th>Role</th>
                <th>Manage</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u: any) => (
                <tr key={u.username}>
                  <td>{u.username}</td>
                  <td>
                    {u.auth_type === "oidc" ? (
                      <span className="badge-ok">OIDC</span>
                    ) : (
                      <span className="badge-muted">Local</span>
                    )}
                  </td>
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
                  <td colSpan={4} className="empty">
                    No users found
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: "14px", alignItems: "start" }}>
      <section className="glass-card">
        <div className="ufw-status-row" style={{ marginBottom: "10px" }}>
          <h2 style={{ margin: 0 }}>Channels</h2>
          <button
            type="button"
            className="btn-primary"
            onClick={() => {
              setChannelModalMode("add");
              setEditingChannel(undefined);
              setChannelModalOpen(true);
            }}
          >
            Add
          </button>
        </div>
        {channelNotice && (
          <p
            className={channelNotice.type === "error" ? "auth-error" : "recovery-notice"}
            role="status"
            style={{ textAlign: "left", marginBottom: "10px" }}
          >
            {channelNotice.text}
          </p>
        )}
        <div className="table-container">
          <table className="log-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Provider</th>
                <th style={{ textAlign: "center" }}>Audit</th>
                <th style={{ textAlign: "center" }}>Intrusion</th>
                <th>Status</th>
                <th>Manage</th>
              </tr>
            </thead>
            <tbody>
              {channels.map((ch) => (
                <tr key={ch.id}>
                  <td>{ch.name}</td>
                  <td>
                    <span className="badge">{ch.type.toUpperCase()}</span>
                  </td>
                  <td style={{ textAlign: "center" }}>
                    {ch.events?.audit !== false ? (
                      <span className="badge-ok" title="Audit alerts enabled">Yes</span>
                    ) : (
                      <span className="badge-danger" title="Audit alerts disabled">No</span>
                    )}
                  </td>
                  <td style={{ textAlign: "center" }}>
                    {ch.events?.intrusion !== false ? (
                      <span className="badge-ok" title="Intrusion alerts enabled">Yes</span>
                    ) : (
                      <span className="badge-danger" title="Intrusion alerts disabled">No</span>
                    )}
                  </td>
                  <td>
                    <span className={ch.enabled ? "badge-allow" : "badge"}>
                      {ch.enabled ? "Enabled" : "Disabled"}
                    </span>
                  </td>
                  <td>
                    <div className="rule-actions">
                      <button
                        type="button"
                        className="btn-mini-slate"
                        onClick={() => handleTestSavedChannel(ch)}
                      >
                        Test
                      </button>
                      <button
                        type="button"
                        className="btn-mini-edit"
                        onClick={() => {
                          setChannelModalMode("edit");
                          setEditingChannel(ch);
                          setChannelModalOpen(true);
                        }}
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        className="btn-mini-ban"
                        onClick={() => setConfirmDeleteChannel(ch)}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {channels.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    No channels configured.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="glass-card">
        <h2>Notifications</h2>
        <div className="add-form-col" style={{ gap: "14px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <label style={{ margin: 0 }}>Intrusion threshold</label>
            <input
              type="number"
              className="toolbar-control"
              min={1}
              max={100}
              value={tgConfig.intrusion_threshold_pct ?? 25}
              onChange={(e) => {
                const raw = Number(e.target.value);
                const clamped = Number.isFinite(raw) ? Math.min(100, Math.max(1, raw)) : 25;
                setTgConfig({ ...tgConfig, intrusion_threshold_pct: clamped });
              }}
              style={{ width: "44px", paddingLeft: "6px", paddingRight: "4px", textAlign: "center" }}
            />
            <span style={{ fontSize: "0.9em", color: "var(--text-muted)" }}>
              % increase in firewall blocks p/m
            </span>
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

      <NotificationChannelModal
        isOpen={channelModalOpen}
        mode={channelModalMode}
        initialData={editingChannel}
        onClose={() => setChannelModalOpen(false)}
        onSubmit={handleChannelSubmit}
        onTestDraft={handleTestDraftChannel}
      />

      <UserModal
        isOpen={userModalOpen}
        mode={userModalMode}
        initialData={editingUser}
        superadminCount={superadminCount}
        onClose={() => setUserModalOpen(false)}
        onSubmit={handleUserModalSubmit}
      />

      {confirmDeleteChannel && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteChannel(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete Channel</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteChannel(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Are you sure you want to delete notification channel{" "}
              <strong>{confirmDeleteChannel.name}</strong> ({confirmDeleteChannel.type.toUpperCase()})?
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDeleteChannel(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(
                    `/api/notifications/channels/${encodeURIComponent(confirmDeleteChannel.id || "")}`,
                    "DELETE"
                  );
                  setConfirmDeleteChannel(null);
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}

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
