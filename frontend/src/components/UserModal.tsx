import { useEffect, useState } from "react";

export interface UserFormData {
  username: string;
  role: "admin" | "superadmin";
  auth_type: "local" | "oidc";
  password: string;
  confirmPassword: string;
}

interface UserModalProps {
  isOpen: boolean;
  mode: "add" | "edit";
  initialData?: { username: string; role: "admin" | "superadmin"; auth_type?: "local" | "oidc" };
  superadminCount: number;
  onClose: () => void;
  onSubmit: (data: UserFormData) => Promise<string | null>;
}

const DEFAULT_FORM: UserFormData = {
  username: "",
  role: "admin",
  auth_type: "local",
  password: "",
  confirmPassword: "",
};

function validateUserForm(
  form: UserFormData,
  mode: "add" | "edit",
  initialRole: "admin" | "superadmin" | undefined,
  superadminCount: number
): string | null {
  const username = form.username.trim();
  if (mode === "add" && !/^[a-zA-Z0-9_-]{1,64}$/.test(username)) {
    return "Username must be 1–64 characters (letters, numbers, _ or -).";
  }
  if (!["admin", "superadmin"].includes(form.role)) {
    return "Role must be Admin or SuperAdmin.";
  }
  if (
    mode === "edit" &&
    initialRole === "superadmin" &&
    form.role !== "superadmin" &&
    superadminCount <= 1
  ) {
    return "Cannot remove the last SuperAdmin. At least one SuperAdmin is required.";
  }

  const pwd = form.password;
  const confirm = form.confirmPassword;
  if (form.auth_type === "local" && (mode === "add" || pwd.length > 0 || confirm.length > 0)) {
    if (
      Array.from(pwd).length < 12 ||
      new TextEncoder().encode(pwd).length > 72
    ) {
      return "Password must be 12–72 characters (up to 72 UTF-8 bytes).";
    }
    if (pwd !== confirm) {
      return "Passwords do not match.";
    }
  }

  return null;
}

function UserModal({
  isOpen,
  mode,
  initialData,
  superadminCount,
  onClose,
  onSubmit,
}: UserModalProps) {
  const [form, setForm] = useState<UserFormData>(DEFAULT_FORM);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setForm(
        initialData
          ? {
              username: initialData.username,
              role: initialData.role,
              auth_type: initialData.auth_type || "local",
              password: "",
              confirmPassword: "",
            }
          : DEFAULT_FORM
      );
      setError(null);
      setSubmitting(false);
    }
  }, [isOpen, initialData]);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const validationError = validateUserForm(
      form,
      mode,
      initialData?.role,
      superadminCount
    );
    if (validationError) {
      setError(validationError);
      return;
    }
    setSubmitting(true);
    setError(null);
    const serverErr = await onSubmit({
      ...form,
      username: form.username.trim(),
    });
    setSubmitting(false);
    if (serverErr) {
      setError(serverErr);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{mode === "add" ? "Add User" : `Edit User: ${form.username}`}</h3>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>

        <form onSubmit={handleSubmit} className="add-form-col">
          {error && (
            <p className="auth-error" role="alert" style={{ textAlign: "left" }}>
              {error}
            </p>
          )}

          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr", gap: "8px" }}>
            <div className="add-form-col">
              <label>Username</label>
              <input
                value={form.username}
                disabled={mode === "edit"}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                placeholder="e.g. operator1"
                maxLength={64}
              />
            </div>

            <div className="add-form-col">
              <label>Auth Type</label>
              <select
                value={form.auth_type}
                onChange={(e) =>
                  setForm({ ...form, auth_type: e.target.value as "local" | "oidc", password: "", confirmPassword: "" })
                }
              >
                <option value="local">Local</option>
                <option value="oidc">OIDC</option>
              </select>
            </div>

            <div className="add-form-col">
              <label>Role</label>
              <select
                value={form.role}
                onChange={(e) =>
                  setForm({ ...form, role: e.target.value as "admin" | "superadmin" })
                }
              >
                <option value="admin">Admin</option>
                <option value="superadmin">SuperAdmin</option>
              </select>
            </div>
          </div>

          {form.auth_type === "oidc" ? (
            <p style={{ margin: "8px 0 0", fontSize: "0.85em", color: "var(--text-muted)" }}>
              This user authenticates via the configured OIDC provider (no local password). Username must match the provider&apos;s username/email claim.
            </p>
          ) : (
            <>
              <label style={{ marginTop: "7px" }}>
                {mode === "add" ? "Password" : "New Password (optional)"}{" "}
                <span style={{ fontWeight: 400 }}>(12–72 characters)</span>
              </label>
              <input
                type="password"
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                placeholder={
                  mode === "add" ? "Enter password" : "Leave blank to keep current password"
                }
                maxLength={72}
                autoComplete="new-password"
              />

              <label style={{ marginTop: "7px" }}>Confirm Password</label>
              <input
                type="password"
                value={form.confirmPassword}
                onChange={(e) => setForm({ ...form, confirmPassword: e.target.value })}
                placeholder="Re-type password"
                maxLength={72}
                autoComplete="new-password"
              />
            </>
          )}

          <div className="modal-actions">
            <button type="button" className="btn-slate" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={submitting}>
              {submitting ? "Saving..." : mode === "add" ? "Add" : "Save"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default UserModal;
