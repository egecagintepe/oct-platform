import { useState, FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { apiFetch, AuthMeResponse, setCsrfToken } from "../api/client";
import { SentinelLogo } from "../components/SentinelLogo";

interface LoginViewProps {
  onSuccess: (me: AuthMeResponse) => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const { t } = useTranslation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const loginRes = await apiFetch<{ csrf_token: string }>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setCsrfToken(loginRes.csrf_token);
      const me = await apiFetch<AuthMeResponse>("/auth/me");
      if (me.csrf_token) setCsrfToken(me.csrf_token);
      onSuccess(me);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: "24px",
        background: "var(--bg-canvas)",
      }}
    >
      <div className="card" style={{ width: "100%", maxWidth: 400, padding: 28 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
          <SentinelLogo size={32} />
          <div>
            <h1 style={{ margin: 0, fontSize: 20 }}>{t("login_title")}</h1>
            <p style={{ margin: 0, fontSize: 13, color: "var(--text-muted)" }}>{t("login_subtitle")}</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 13, fontWeight: 500 }}>
            {t("username")}
            <input
              className="input"
              name="username"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 13, fontWeight: 500 }}>
            {t("password")}
            <input
              className="input"
              type="password"
              name="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          {error && (
            <div
              role="alert"
              style={{
                padding: "8px 12px",
                borderRadius: "var(--radius-sm)",
                background: "var(--status-malicious-bg)",
                color: "var(--status-malicious)",
                fontSize: 13,
              }}
            >
              {error}
            </div>
          )}
          <button type="submit" className="btn btn-primary" disabled={busy} style={{ justifyContent: "center" }}>
            {busy ? t("loading") : t("sign_in")}
          </button>
        </form>
      </div>
    </div>
  );
}
