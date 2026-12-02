import type { FormEvent } from "react"
import { useI18n } from "../i18n"

interface LoginProps {
  onLogin: (token: string) => void;
}

function LoginForm({ onLogin }: LoginProps) {
  const { t } = useI18n()

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const formData = new FormData(e.currentTarget);
    const username = formData.get("user") as string;
    const password = formData.get("pass") as string;

    const fd = new FormData();
    fd.append("username", username);
    fd.append("password", password);

    try {
      const res = await fetch("/api/auth/login", { method: "POST", body: fd });
      if (!res.ok) {
        alert(t("login.failed"));
        return;
      }

      const data = await res.json();
      if (typeof data.access_token !== "string" || !data.access_token) {
        alert(t("login.connection_failed"));
        return;
      }
      onLogin(data.access_token);
    } catch {
      alert(t("login.connection_failed"));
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
            <h2 style={{ margin: 0 }}>UFW Administration</h2>
          </div>
          <span style={{ fontSize: "1.05em", fontWeight: 600, color: "var(--text-muted)" }}>
            {t("login.submit")}
          </span>
        </div>
        <input name="user" placeholder={t("login.username")} autoComplete="username" />
        <input name="pass" type="password" placeholder={t("login.password")} autoComplete="current-password" />
        <button className="btn-reload">{t("login.submit")}</button>
      </form>
    </div>
  );
}

export default LoginForm;
