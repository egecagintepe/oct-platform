import { chromium } from "../../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const url = "http://127.0.0.1:18400";
const envText = fs.readFileSync(path.resolve(".env"), "utf-8");
const pwLine = envText.split(/\r?\n/).find((l) => l.startsWith("SENTINEL_BOOTSTRAP_TOKEN="));
const password = pwLine ? pwLine.split("=", 2)[1].trim() : "";

const lightDir = path.resolve("evidence/convergence/mocha-light");
const darkDir = path.resolve("evidence/convergence/obsidian-dark");
fs.mkdirSync(lightDir, { recursive: true });
fs.mkdirSync(darkDir, { recursive: true });

const browser = await chromium.launch({
  executablePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  headless: true,
});

const context = await browser.newContext({ viewport: { width: 1440, height: 960 }, locale: "en-US" });
const page = await context.newPage();
await page.addInitScript(() => localStorage.setItem("oct.language", "en"));

const errors = [];
page.on("pageerror", (e) => errors.push(`PAGEERROR: ${e.message}`));
page.on("response", (r) => {
  if (r.status() >= 500) errors.push(`HTTP ${r.status()} on ${r.url()}`);
});

await page.goto(url, { waitUntil: "networkidle" });
await page.fill('input[name="username"]', "admin");
await page.fill('input[name="password"]', password);
await page.click('button[type="submit"]');
await page.waitForSelector(".rail, nav", { timeout: 10000 });
// Switch to EN if browser auto-detected Turkish locale
const langBtn = page.locator('header button:has-text("TR")');
if ((await langBtn.count()) > 0) {
  await langBtn.first().click();
  await page.waitForTimeout(200);
}
await page.waitForSelector("text=Command Center", { timeout: 10000 });
await page.waitForSelector("text=135", { timeout: 10000 });
await page.keyboard.press("Escape");
await page.waitForTimeout(150);

// Ensure Mocha Light first
const curTheme = await page.getAttribute("html", "data-theme");
if (curTheme === "obsidian-dark") {
  await page.click('button[aria-label*="Switch to"], button[aria-label*="theme"]');
  await page.waitForTimeout(200);
}

const screens = [
  ["01_command", "Command Center", "Coverage gaps"],
  ["02_lookup", "Deep Lookup", "Lookup"],
  ["03_explorer", "Explorer", "Intelligence Explorer"],
  ["04_paste", "Smart Paste & Bulk", "Extract & Local Lookup"],
  ["05_watchlists", "Watchlists", "Create Watchlist"],
  ["06_investigations", "Investigations", "Investigation Workspace"],
  ["07_logs", "Log Analyzer", "Local Log Analyzer"],
  ["08_automation", "Automation", "Automation Center"],
  ["09_integrations", "Integration Hub", "Quick Connect Wizard"],
  ["10_vulns", "Threat Graph & KEV", "Vulnerability Intelligence"],
  ["11_detection", "Detection Center", "Validate & Save Draft"],
  ["12_feeds", "Feed Center", "CERT Polska Warning List"],
  ["13_maintenance", "Maintenance", "INSTALLED VERSION"],
  ["14_admin", "Admin & Audit", "Audit Log"],
  ["15_gallery", "Design System", "Design System"],
];

for (const [slug, navText, waitText] of screens) {
  await page.locator(".rail, nav").locator(`text=${navText}`).first().click();
  await page.waitForSelector(`text=${waitText}`, { timeout: 10000 });
  await page.waitForTimeout(150);
  await page.screenshot({ path: path.join(lightDir, `${slug}.png`) });
}

// Interactive test: Deep Lookup 1.10.16.42
await page.locator(".rail, nav").locator("text=Deep Lookup").first().click();
await page.fill('input[aria-label="IOC Lookup Query"]', "1.10.16.42");
await page.locator('main button[type="submit"]').click();
await page.waitForSelector("text=1[.]10[.]16[.]42", { timeout: 10000 });
await page.screenshot({ path: path.join(lightDir, "02_lookup_result.png") });

// Switch to Obsidian Dark and capture all 15 screens
await page.click('button[aria-label*="Switch to"], button[aria-label*="theme"]');
await page.waitForTimeout(250);
const darkCheck = await page.getAttribute("html", "data-theme");
if (darkCheck !== "obsidian-dark") throw new Error(`Expected obsidian-dark, got ${darkCheck}`);

for (const [slug, navText, waitText] of screens) {
  await page.locator(".rail, nav").locator(`text=${navText}`).first().click();
  await page.waitForSelector(`text=${waitText}`, { timeout: 10000 });
  await page.waitForTimeout(150);
  await page.screenshot({ path: path.join(darkDir, `${slug}.png`) });
}

// Ctrl+K Command Palette
await page.keyboard.press("Control+k");
await page.waitForTimeout(200);
await page.screenshot({ path: path.join(darkDir, "palette.png") });
await page.keyboard.press("Escape");

await browser.close();

if (errors.length > 0) {
  console.error("E2E ERRORS:", errors);
  process.exit(1);
}
console.log("CONVERGENCE_15_SCREENS_E2E_AND_VISUAL_CHECK: PASS");
