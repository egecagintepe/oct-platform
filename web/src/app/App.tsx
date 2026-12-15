import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  Bell,
  ClipboardPaste,
  Compass,
  Database,
  FileSearch,
  FolderKanban,
  LogOut,
  Moon,
  Network,
  Search,
  Share2,
  Shield,
  ShieldCheck,
  Sun,
  Workflow,
  Wrench,
} from "lucide-react";
import { apiFetch, AuthMeResponse, setCsrfToken } from "../api/client";
import { SentinelLogo } from "../components/SentinelLogo";
import { AdminView } from "../features/AdminView";
import { AutomationView } from "../features/AutomationView";
import { CommandCenterView } from "../features/CommandCenterView";
import { DetectionCenterView } from "../features/DetectionCenterView";
import { ExplorerView } from "../features/ExplorerView";
import { FeedCenterView } from "../features/FeedCenterView";
import { IntegrationHubView } from "../features/IntegrationHubView";
import { InvestigationsView } from "../features/InvestigationsView";
import { LogAnalyzerView } from "../features/LogAnalyzerView";
import { LoginView } from "../features/LoginView";
import { LookupView } from "../features/LookupView";
import { MaintenanceView } from "../features/MaintenanceView";
import { SmartPasteView } from "../features/SmartPasteView";
import { VulnIntelView } from "../features/VulnIntelView";
import { WatchlistsView } from "../features/WatchlistsView";

type TabKey =
  | "command"
  | "lookup"
  | "explorer"
  | "paste"
  | "watchlists"
  | "investigations"
  | "logs"
  | "automation"
  | "integrations"
  | "vulns"
  | "detection"
  | "maintenance"
  | "feeds"
  | "admin";

export function App() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const [me, setMe] = useState<AuthMeResponse | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [tab, setTab] = useState<TabKey>("command");
  const [lookupSeed, setLookupSeed] = useState<string | undefined>(undefined);
  const [theme, setTheme] = useState<"mocha-light" | "obsidian-dark">("mocha-light");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");

  useEffect(() => {
    apiFetch<AuthMeResponse>("/auth/me")
      .then((res) => {
        if (res.csrf_token) setCsrfToken(res.csrf_token);
        setMe(res);
        if (res.preferences.theme === "obsidian-dark") setTheme("obsidian-dark");
        if (res.preferences.language) void i18n.changeLanguage(res.preferences.language);
      })
      .catch(() => setMe(null))
      .finally(() => setAuthChecked(true));
  }, [i18n]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === "Escape") {
        setPaletteOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  async function handleLogout() {
    await apiFetch("/auth/logout", { method: "POST" }).catch(() => {});
    setCsrfToken(null);
    qc.clear();
    setMe(null);
  }

  function toggleTheme() {
    const next = theme === "mocha-light" ? "obsidian-dark" : "mocha-light";
    setTheme(next);
    if (me) {
      void apiFetch("/auth/preferences", {
        method: "PUT",
        body: JSON.stringify({ theme: next, language: i18n.language === "tr" ? "tr" : "en", density: "comfortable" }),
      });
    }
  }

  function toggleLang() {
    const next = i18n.language === "tr" ? "en" : "tr";
    void i18n.changeLanguage(next);
    if (me) {
      void apiFetch("/auth/preferences", {
        method: "PUT",
        body: JSON.stringify({ theme, language: next, density: "comfortable" }),
      });
    }
  }

  if (!authChecked) {
    return <div style={{ padding: 32 }}>{t("loading")}</div>;
  }

  if (!me) {
    return (
      <LoginView
        onSuccess={(userMe) => {
          setMe(userMe);
          if (userMe.preferences.theme === "obsidian-dark") setTheme("obsidian-dark");
        }}
      />
    );
  }

  const navItems: Array<{ key: TabKey; label: string; icon: React.ReactNode }> = [
    { key: "command", label: t("nav_command_center"), icon: <Activity size={16} /> },
    { key: "lookup", label: t("nav_lookup"), icon: <Search size={16} /> },
    { key: "explorer", label: t("nav_explorer"), icon: <Compass size={16} /> },
    { key: "paste", label: t("nav_smart_paste"), icon: <ClipboardPaste size={16} /> },
    { key: "watchlists", label: t("nav_watchlists"), icon: <Bell size={16} /> },
    { key: "investigations", label: t("nav_investigations"), icon: <FolderKanban size={16} /> },
    { key: "logs", label: t("nav_log_analyzer"), icon: <FileSearch size={16} /> },
    { key: "automation", label: t("nav_automation"), icon: <Workflow size={16} /> },
    { key: "integrations", label: t("nav_integrations"), icon: <Share2 size={16} /> },
    { key: "vulns", label: t("nav_intel_graph"), icon: <Network size={16} /> },
    { key: "detection", label: "Detection Center", icon: <Shield size={16} /> },
    { key: "feeds", label: t("nav_feeds"), icon: <Database size={16} /> },
    { key: "maintenance", label: "Maintenance", icon: <Wrench size={16} /> },
    { key: "admin", label: t("nav_admin"), icon: <ShieldCheck size={16} /> },
  ];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <SentinelLogo size={24} />
          <strong style={{ fontSize: 15, letterSpacing: "-0.01em" }}>{t("app_name")}</strong>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>SOC Workspace</span>
        </div>

        <button
          className="btn"
          style={{ minWidth: 280, justifyContent: "space-between", color: "var(--text-muted)" }}
          onClick={() => setPaletteOpen(true)}
        >
          <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Search size={14} /> {t("search_placeholder")}
          </span>
        </button>

        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <button className="btn" onClick={toggleLang} aria-label="Toggle language">
            {i18n.language.toUpperCase()}
          </button>
          <button className="btn" onClick={toggleTheme} aria-label="Toggle theme">
            {theme === "mocha-light" ? <Moon size={15} /> : <Sun size={15} />}
          </button>
          <span style={{ fontSize: 12.5, color: "var(--text-secondary)", padding: "0 6px" }}>
            {me.user.username} ({me.user.role})
          </span>
          <button className="btn" onClick={handleLogout} aria-label={t("sign_out")}>
            <LogOut size={15} />
          </button>
        </div>
      </header>

      <nav className="sidebar" aria-label="Primary Navigation">
        {navItems.map((item) => (
          <button
            key={item.key}
            className="nav-btn"
            data-active={tab === item.key}
            onClick={() => setTab(item.key)}
          >
            {item.icon}
            {item.label}
          </button>
        ))}
      </nav>

      <main className="main-area">
        {tab === "command" && (
          <CommandCenterView
            onQuickLookup={(q) => {
              setLookupSeed(q);
              setTab("lookup");
            }}
          />
        )}
        {tab === "lookup" && <LookupView initialQuery={lookupSeed} />}
        {tab === "explorer" && (
          <ExplorerView
            onInspect={(canon) => {
              setLookupSeed(canon);
              setTab("lookup");
            }}
          />
        )}
        {tab === "paste" && <SmartPasteView />}
        {tab === "watchlists" && <WatchlistsView />}
        {tab === "investigations" && <InvestigationsView />}
        {tab === "logs" && <LogAnalyzerView />}
        {tab === "automation" && <AutomationView userRole={me.user.role} />}
        {tab === "integrations" && <IntegrationHubView userRole={me.user.role} />}
        {tab === "vulns" && <VulnIntelView />}
        {tab === "detection" && <DetectionCenterView userRole={me.user.role} />}
        {tab === "feeds" && <FeedCenterView userRole={me.user.role} />}
        {tab === "maintenance" && <MaintenanceView />}
        {tab === "admin" && <AdminView userRole={me.user.role} />}
      </main>

      {paletteOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Quick Lookup Command Palette"
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.45)",
            display: "grid",
            placeItems: "start center",
            paddingTop: "14vh",
            zIndex: 50,
          }}
          onClick={() => setPaletteOpen(false)}
        >
          <div
            className="card"
            style={{
              width: "100%",
              maxWidth: 540,
              background: "var(--bg-chrome-glass)",
              backdropFilter: "blur(16px)",
              boxShadow: "var(--shadow-md)",
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (paletteQuery.trim()) {
                  setLookupSeed(paletteQuery.trim());
                  setTab("lookup");
                  setPaletteOpen(false);
                  setPaletteQuery("");
                }
              }}
              style={{ display: "flex", gap: 8 }}
            >
              <input
                autoFocus
                className="input mono"
                placeholder="Type IP, domain, URL, hash, or CVE and press Enter..."
                value={paletteQuery}
                onChange={(e) => setPaletteQuery(e.target.value)}
              />
              <button type="submit" className="btn btn-primary">Go</button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
