import { tr } from "./tr";
import i18n from "i18next";
import { initReactI18next } from "react-i18next";

const resources = {
  en: {
    translation: {
      app_name: "OCT",
      app_subtitle: "Threat Intelligence & SOC Workspace",
      nav_command_center: "Command Center",
      nav_lookup: "Deep Lookup",
      nav_explorer: "Explorer",
      nav_smart_paste: "Smart Paste & Bulk",
      nav_feeds: "Feed Center",
      nav_admin: "Admin & Audit",
      nav_watchlists: "Watchlists",
      nav_investigations: "Investigations",
      nav_log_analyzer: "Log Analyzer",
      nav_automation: "Automation",
      nav_integrations: "Integration Hub",
      nav_intel_graph: "Threat Graph & KEV",
      search_placeholder: "Lookup IP, CIDR, domain, URL, hash, CVE... (Ctrl+K)",
      login_title: "Sign in to OCT",
      login_subtitle: "Isolated Threat Intelligence & SOC Platform",
      username: "Username",
      password: "Password",
      sign_in: "Sign In",
      sign_out: "Sign Out",
      theme_light: "Mocha Light",
      theme_dark: "Obsidian Dark",
      theme_system: "System",
      copy_defanged: "Copy Defanged",
      copy_raw: "Copy Raw",
      no_data: "Unknown (No Hit)",
      loading: "Loading...",
      coverage_gaps: "Coverage Transparency",
      evidence_inspector: "Evidence Inspector",
    },
  },
  tr: {
    translation: {
      app_name: "OCT",
      app_subtitle: "Tehdit İstihbaratı & SOC Çalışma Alanı",
      nav_command_center: "Komuta Merkezi",
      nav_lookup: "Derin Sorgu",
      nav_explorer: "İstihbarat Gezgini",
      nav_smart_paste: "Toplu Sorgu",
      nav_feeds: "Kaynak Merkezi",
      nav_admin: "Yönetim ve Denetim",
      nav_watchlists: "İzleme Listeleri",
      nav_investigations: "İncelemeler",
      nav_log_analyzer: "Günlük Analizi",
      nav_automation: "Otomasyon",
      nav_integrations: "Entegrasyonlar",
      nav_intel_graph: "Tehdit Grafiği ve KEV",
      search_placeholder: "IP, CIDR, domain, URL, hash, CVE ara... (Ctrl+K)",
      login_title: "OCT’ye giriş yap",
      login_subtitle: "Tehdit istihbaratı ve SOC çalışma alanı",
      username: "Kullanıcı Adı",
      password: "Parola",
      sign_in: "Giriş Yap",
      sign_out: "Çıkış Yap",
      theme_light: "Mocha Açık",
      theme_dark: "Obsidian Koyu",
      theme_system: "Sistem",
      copy_defanged: "Etkisiz hâlini kopyala",
      copy_raw: "Ham değeri kopyala",
      no_data: "Bilinmiyor (Kayıt Yok)",
      loading: "Yükleniyor...",
      coverage_gaps: "Kapsam Şeffaflığı",
      evidence_inspector: "Kanıt İnceleyici",
    },
  },
};

i18n.use(initReactI18next).init({
  resources,
  lng: localStorage.getItem("oct.language") === "en" ? "en" : "tr",
  fallbackLng: "en",
  interpolation: { escapeValue: false },
});

export default i18n;

function updateDocument() {
  document.documentElement.lang = i18n.language;
  document.title = "OCT — " + i18n.t("app_subtitle");
}
updateDocument();
i18n.on("languageChanged", updateDocument);
export function copy(source: string) {
  return i18n.language === "tr" &&
    Object.prototype.hasOwnProperty.call(tr, source)
    ? tr[source]
    : source;
}
