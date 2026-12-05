import { useEffect, useState, type FormEvent } from "react"
import { useI18n } from "../i18n"

interface LoginProps {
  onLogin: (token: string) => void;
  initialError?: string | null;
}

function LoginForm({ onLogin, initialError = null }: LoginProps) {
  const { t } = useI18n()
  const [errorMsg, setErrorMsg] = useState<string | null>(initialError)
  const [oidcConfig, setOidcConfig] = useState<{ enabled: boolean; display_name: string }>({
    enabled: false,
    display_name: "SSO / OIDC",
  })

  useEffect(() => {
    if (initialError) setErrorMsg(initialError)
  }, [initialError])

  useEffect(() => {
    let active = true
    fetch("/api/auth/oidc/config")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data && typeof data.enabled === "boolean") {
          setOidcConfig({
            enabled: data.enabled,
            display_name: data.display_name || "SSO / OIDC",
          })
        }
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [])

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg(null);
    const formData = new FormData(e.currentTarget);
    const username = formData.get("user") as string;
    const password = formData.get("pass") as string;

    const fd = new FormData();
    fd.append("username", username);
    fd.append("password", password);

    try {
      const res = await fetch("/api/auth/login", { method: "POST", body: fd });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        setErrorMsg(
          res.status === 403 && typeof errData?.detail === "string"
            ? errData.detail
            : t("login.failed")
        );
        return;
      }

      const data = await res.json();
      if (typeof data.access_token !== "string" || !data.access_token) {
        setErrorMsg(t("login.connection_failed"));
        return;
      }
      onLogin(data.access_token);
    } catch {
      setErrorMsg(t("login.connection_failed"));
    }
  };

  return (
    <div className="auth-screen">
      <form className="glass-card auth-card" onSubmit={handleSubmit}>
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: "6px",
            marginBottom: "6px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: "10px" }}>
            <img src="/favicon.svg" alt="" width={56} height={56} className="brand-logo" />
            <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start" }}>
              <h2 style={{ margin: 0 }}>UFW Management</h2>
              <span style={{ fontSize: "0.75rem", color: "var(--accent-blue-hover)", lineHeight: 1.15 }}>
                (Uncomplicated Firewall)
              </span>
            </div>
            <span className="badge">v{__APP_VERSION__}</span>
          </div>
        </div>
        <input name="user" placeholder={t("login.username")} autoComplete="username" />
        <input name="pass" type="password" placeholder={t("login.password")} autoComplete="current-password" />
        {errorMsg && (
          <p className="auth-error" role="alert">
            {errorMsg}
          </p>
        )}
        <button className="btn-reload">{t("login.submit")}</button>
        {oidcConfig.enabled && (
          <>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", margin: "6px 0", color: "var(--text-muted)", fontSize: "0.82rem" }}>
              <span style={{ flex: 1, height: "1px", background: "var(--card-border)" }} />
              <span>or</span>
              <span style={{ flex: 1, height: "1px", background: "var(--card-border)" }} />
            </div>
            <button
              type="button"
              className="btn-slate"
              style={{ width: "100%" }}
              onClick={() => {
                window.location.href = "/api/auth/oidc/login";
              }}
            >
              Sign in with {oidcConfig.display_name}
            </button>
          </>
        )}
      </form>
    </div>
  );
}

export default LoginForm;
