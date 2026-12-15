import { copy } from "../i18n";
import { Button } from "../components/Button";
import { Ridge } from "../components/Studio";
import { useState, FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { apiFetch, AuthMeResponse, setCsrfToken } from "../api/client";
import { OctLogo } from "../components/OctLogo";

interface LoginViewProps {
  themeToggle: React.ReactNode;
  onSuccess: (me: AuthMeResponse) => void;
}

export function LoginView({ onSuccess, themeToggle }: LoginViewProps) {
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
      setError(err instanceof Error ? err.message : copy("Login failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <div className="hero">
        <Ridge />
        <div className="brand">
          <OctLogo />
          OCT
        </div>
      </div>
      <div className="stack">
        <div className="between">
          <small>{copy("SOC Workspace")}</small>
          {themeToggle}
        </div>
        <div>
          <h1>{t("login_title")}</h1>
          <p>{t("login_subtitle")}</p>
        </div>
        <form onSubmit={handleSubmit} className="stack">
          <label className="stack">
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
          <label className="stack">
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
            <div role="alert" className="danger">
              {error}
            </div>
          )}
          <Button type="submit" primary disabled={busy}>
            {busy ? t("loading") : t("sign_in")}
          </Button>
        </form>
      </div>
    </main>
  );
}
