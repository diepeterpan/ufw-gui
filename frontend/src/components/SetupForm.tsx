import { useState } from "react";
import type { FormEvent } from "react";
import { useI18n } from "../i18n";

interface SetupProps {
  storageInitialized?: boolean;
  onComplete: () => void;
}

function SetupForm({ storageInitialized = true, onComplete }: SetupProps) {
  const { t } = useI18n();
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [initStorage, setInitStorage] = useState(false);

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const formData = new FormData(form);
    const username = String(formData.get("user") || "").trim();
    const password = String(formData.get("pass") || "");
    const confirmPassword = String(formData.get("confirm_pass") || "");
    const setupToken = String(formData.get("setup_token") || "");
    const tokenInput = form.elements.namedItem("setup_token") as HTMLInputElement;

    setError("");
    if (window.location.protocol !== "https:") {
      tokenInput.value = "";
      setError(t("setup.error_https"));
      return;
    }
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(username)) {
      tokenInput.value = "";
      setError("Username must be 1–64 characters (letters, numbers, _ or -).");
      return;
    }
    if (Array.from(password).length < 12 || new TextEncoder().encode(password).length > 72) {
      tokenInput.value = "";
      setError(t("setup.error_password"));
      return;
    }
    if (password !== confirmPassword) {
      tokenInput.value = "";
      setError("Passwords do not match.");
      return;
    }
    if (!storageInitialized && !initStorage) {
      tokenInput.value = "";
      setError("Please confirm initializing empty persistent storage.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch("/api/auth/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username,
          password,
          setup_token: setupToken,
          init_storage: !storageInitialized ? initStorage : false,
        }),
      });

      if (res.ok) {
        form.reset();
        onComplete();
      } else if (res.status === 503) {
        setError(t("setup.error_unavailable"));
      } else if (res.status === 403) {
        setError(t("setup.error_forbidden"));
      } else {
        setError(t("setup.error_generic"));
      }
    } catch {
      setError(t("setup.error_network"));
    } finally {
      tokenInput.value = "";
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-screen">
      <form className="glass-card auth-card" onSubmit={handleSubmit}>
        <h2>{t("setup.title")}</h2>
        <p className="auth-hint" id="setup-help">{t("setup.hint")}</p>
        <label className="auth-field" htmlFor="setup-user">
          {t("setup.username")}
          <input id="setup-user" name="user" autoComplete="username" maxLength={64} required />
        </label>
        <label className="auth-field" htmlFor="setup-pass">
          {t("setup.password")} <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>(12–72 characters)</span>
          <input id="setup-pass" name="pass" type="password" autoComplete="new-password" maxLength={72} required />
        </label>
        <label className="auth-field" htmlFor="setup-confirm-pass">
          Confirm Password
          <input id="setup-confirm-pass" name="confirm_pass" type="password" autoComplete="new-password" maxLength={72} required />
        </label>
        <label className="auth-field" htmlFor="setup-token">
          {t("setup.token")}
          <input id="setup-token" name="setup_token" type="password" autoComplete="off" maxLength={256} aria-describedby="setup-help" required />
        </label>
        {!storageInitialized && (
          <label
            className="auth-field"
            htmlFor="setup-init-storage"
            style={{
              flexDirection: "row",
              alignItems: "center",
              gap: "8px",
              fontWeight: 500,
              cursor: "pointer",
            }}
          >
            <input
              id="setup-init-storage"
              type="checkbox"
              checked={initStorage}
              onChange={(e) => setInitStorage(e.target.checked)}
              style={{ width: "auto", height: "auto", margin: 0 }}
            />
            <span>Initialize empty persistent storage (data/)</span>
          </label>
        )}
        {error && <p className="auth-error" role="alert">{error}</p>}
        <button className="btn-reload" type="submit" disabled={submitting}>
          {submitting ? t("setup.submitting") : t("setup.submit")}
        </button>
      </form>
    </div>
  );
}

export default SetupForm;
