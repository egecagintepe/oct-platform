import { copy } from "../i18n";
import { Button } from "../components/Button";
import {
  Settings2,
  PanelLeft,
  PanelsTopLeft,
  ChevronRight,
} from "lucide-react";
import { Modal, Gallery, Toast } from "../components/Studio";
import { useIsFetching } from "@tanstack/react-query";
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
import { OctLogo } from "../components/OctLogo";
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
  | "admin"
  | "gallery";

export function App() {
  const { t, i18n } = useTranslation();
  const [settings, setSettings] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [notice, setNotice] = useState("");
  const fetching = useIsFetching();
  const qc = useQueryClient();
  const [me, setMe] = useState<AuthMeResponse | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [tab, setTab] = useState<TabKey>("command");
  const [lookupSeed, setLookupSeed] = useState<string | undefined>(undefined);
  const [theme, setTheme] = useState<"mocha-light" | "obsidian-dark">(
    "mocha-light",
  );
  const [lookupVersion, repeatLookup] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");

  useEffect(() => {
    apiFetch<AuthMeResponse>("/auth/me")
      .then((res) => {
        if (res.csrf_token) setCsrfToken(res.csrf_token);
        setMe(res);
        if (res.preferences.theme === "obsidian-dark")
          setTheme("obsidian-dark");
      })
      .catch(() => setMe(null))
      .finally(() => setAuthChecked(true));
  }, [i18n]);

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [tab, lookupVersion]);
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (me) {
          setSettings(false);
          setDrawer(false);
          setPaletteOpen((v) => !v);
        }
      } else if (e.key === "Escape") {
        setPaletteOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [me]);

  useEffect(
    () =>
      qc.getMutationCache().subscribe((event) => {
        if (event.type === "updated" && event.action.type === "error")
          setNotice(copy("Action failed. Check access and try again."));
      }),
    [qc],
  );
  useEffect(
    () =>
      qc.getQueryCache().subscribe((event) => {
        if (event.type === "updated" && event.action.type === "error")
          setNotice(
            copy("Unable to load data.") + " " + event.action.error.message,
          );
      }),
    [qc],
  );
  useEffect(() => {
    if (notice) {
      const id = setTimeout(() => setNotice(""), 5000);
      return () => clearTimeout(id);
    }
  }, [notice]);
  async function handleLogout() {
    await apiFetch("/auth/logout", { method: "POST" }).catch(() => {});
    setCsrfToken(null);
    qc.clear();
    setMe(null);
    setTab("command");
    setLookupSeed(undefined);
    setPaletteQuery("");
  }

  function toggleTheme() {
    const next = theme === "mocha-light" ? "obsidian-dark" : "mocha-light";
    setTheme(next);
    if (me) {
      void apiFetch("/auth/preferences", {
        method: "PUT",
        body: JSON.stringify({
          theme: next,
          language: localStorage.getItem("oct.language")
            ? i18n.language === "tr"
              ? "tr"
              : "en"
            : me.preferences.language,
          density: "comfortable",
        }),
      }).catch(() => setNotice(copy("Preference could not be saved")));
    }
  }

  function toggleLang() {
    const next = i18n.language === "tr" ? "en" : "tr";
    localStorage.setItem("oct.language", next);
    void i18n.changeLanguage(next);
    if (me) {
      void apiFetch("/auth/preferences", {
        method: "PUT",
        body: JSON.stringify({ theme, language: next, density: "comfortable" }),
      }).catch(() => setNotice(copy("Preference could not be saved")));
    }
  }

  const themeToggle = (
    <button
      className="icon"
      onClick={toggleTheme}
      aria-label={copy("Toggle theme")}
    >
      {theme === "mocha-light" ? <Moon size={18} /> : <Sun size={18} />}
    </button>
  );
  if (!authChecked) {
    return (
      <div className="notice" role="status">
        {t("loading")}
      </div>
    );
  }

  if (!me) {
    return (
      <LoginView
        themeToggle={
          <div className="row">
            <Button onClick={toggleLang}>
              {i18n.language === "tr" ? "English" : "Türkçe"}
            </Button>
            {themeToggle}
          </div>
        }
        onSuccess={(userMe) => {
          setMe(userMe);
          if (userMe.preferences.theme === "obsidian-dark")
            setTheme("obsidian-dark");
        }}
      />
    );
  }

  const navItems: Array<{ key: TabKey; label: string; icon: React.ReactNode }> =
    [
      {
        key: "command",
        label: t("nav_command_center"),
        icon: <Activity size={16} />,
      },
      { key: "lookup", label: t("nav_lookup"), icon: <Search size={16} /> },
      {
        key: "explorer",
        label: t("nav_explorer"),
        icon: <Compass size={16} />,
      },
      {
        key: "paste",
        label: t("nav_smart_paste"),
        icon: <ClipboardPaste size={16} />,
      },
      {
        key: "watchlists",
        label: t("nav_watchlists"),
        icon: <Bell size={16} />,
      },
      {
        key: "investigations",
        label: t("nav_investigations"),
        icon: <FolderKanban size={16} />,
      },
      {
        key: "logs",
        label: t("nav_log_analyzer"),
        icon: <FileSearch size={16} />,
      },
      {
        key: "automation",
        label: t("nav_automation"),
        icon: <Workflow size={16} />,
      },
      {
        key: "integrations",
        label: t("nav_integrations"),
        icon: <Share2 size={16} />,
      },
      {
        key: "vulns",
        label: t("nav_intel_graph"),
        icon: <Network size={16} />,
      },
      {
        key: "detection",
        label: copy("Detection Center"),
        icon: <Shield size={16} />,
      },
      { key: "feeds", label: t("nav_feeds"), icon: <Database size={16} /> },
      {
        key: "maintenance",
        label: copy("Maintenance"),
        icon: <Wrench size={16} />,
      },
      { key: "admin", label: t("nav_admin"), icon: <ShieldCheck size={16} /> },
      {
        key: "gallery",
        label: copy("Design System"),
        icon: <PanelsTopLeft size={16} />,
      },
    ];
  const current = navItems.find((item) => item.key === tab)!;
  const group = (index: number) =>
    index < 4
      ? copy("Intelligence")
      : index < 11
        ? copy("Operations")
        : copy("System");
  const go = (key: TabKey) => {
    setTab(key);
    setDrawer(false);
    setPaletteOpen(false);
    setPaletteQuery("");
  };
  const navigation = (
    <nav aria-label={copy("Primary Navigation")}>
      {navItems.map((item, index) => (
        <div key={item.key}>
          {[0, 4, 11].includes(index) && <small>{group(index)}</small>}
          <button
            className="nav-btn"
            aria-current={tab === item.key ? "page" : undefined}
            onClick={() => go(item.key)}
          >
            {item.icon}
            {item.label}
          </button>
        </div>
      ))}
    </nav>
  );
  return (
    <div className="app-shell">
      <aside>
        <div className="brand">
          <OctLogo />
          OCT
        </div>
        {navigation}
        <div className="profile">
          <button onClick={() => setSettings(true)}>
            <b>{me.user.username[0]}</b>
            <span>
              {me.user.username}
              <em>{copy(me.user.role)}</em>
            </span>
          </button>
          <button
            className="icon"
            aria-label={t("sign_out")}
            onClick={handleLogout}
          >
            <LogOut size={17} />
          </button>
        </div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <button
            className="icon mobile"
            aria-label={copy("Menu")}
            onClick={() => setDrawer(true)}
          >
            <PanelLeft size={18} />
          </button>
          <div className="crumb">
            {group(navItems.indexOf(current))}
            <ChevronRight size={14} />
            <strong>{current.label}</strong>
          </div>
          <button className="finder" onClick={() => setPaletteOpen(true)}>
            <Search size={16} />
            {copy("Quick lookup")} <kbd>Ctrl K</kbd>
          </button>
          {themeToggle}
          <button
            className="icon"
            aria-label={copy("Settings")}
            onClick={() => setSettings(true)}
          >
            <Settings2 size={18} />
          </button>
          {fetching > 0 && <progress aria-label={t("loading")} />}
        </header>
        <main key={tab} className="main-area">
          {tab === "gallery" && <Gallery />}
          {tab === "command" && (
            <CommandCenterView
              onQuickLookup={(q) => {
                setLookupSeed(q);
                setTab("lookup");
              }}
            />
          )}
          {tab === "lookup" && (
            <LookupView key={lookupVersion} initialQuery={lookupSeed} />
          )}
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
          {tab === "integrations" && (
            <IntegrationHubView userRole={me.user.role} />
          )}
          {tab === "vulns" && <VulnIntelView />}
          {tab === "detection" && (
            <DetectionCenterView userRole={me.user.role} />
          )}
          {tab === "feeds" && <FeedCenterView userRole={me.user.role} />}
          {tab === "maintenance" && <MaintenanceView />}
          {tab === "admin" && <AdminView userRole={me.user.role} />}
        </main>
      </div>
      {drawer && (
        <Modal title="OCT" close={() => setDrawer(false)}>
          {navigation}
          <Button
            onClick={() => {
              setDrawer(false);
              void handleLogout();
            }}
          >
            {t("sign_out")}
          </Button>
        </Modal>
      )}
      {settings && (
        <Modal title={copy("Settings")} close={() => setSettings(false)}>
          <p>
            {me.user.username} · {copy(me.user.role)}
          </p>
          <div className="between">
            {theme === "mocha-light"
              ? copy("Mocha Light")
              : copy("Obsidian Dark")}
            {themeToggle}
          </div>
          <div className="between">
            {copy("Language")}
            <Button onClick={toggleLang}>
              {i18n.language === "tr" ? "Türkçe → English" : "English → Türkçe"}
            </Button>
          </div>
        </Modal>
      )}
      {paletteOpen && (
        <Modal title={copy("Quick lookup")} close={() => setPaletteOpen(false)}>
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              if (paletteQuery.trim()) {
                repeatLookup((v) => v + 1);
                setLookupSeed(paletteQuery.trim());
                go("lookup");
              }
            }}
          >
            <input
              aria-label={copy("Quick lookup")}
              className="input mono"
              placeholder={copy("IP, domain, URL, hash, CVE…")}
              value={paletteQuery}
              onChange={(e) => setPaletteQuery(e.target.value)}
            />
            <Button primary>{copy("Lookup")}</Button>
          </form>
          <nav>
            {navItems
              .filter((item) =>
                item.label
                  .toLocaleLowerCase(i18n.language)
                  .includes(paletteQuery.toLocaleLowerCase(i18n.language)),
              )
              .slice(0, 5)
              .map((item) => (
                <button
                  className="nav-btn"
                  key={item.key}
                  onClick={() => go(item.key)}
                >
                  {item.icon}
                  {item.label}
                </button>
              ))}
          </nav>
        </Modal>
      )}
      {notice && <Toast error>{notice}</Toast>}
    </div>
  );
}
