import { chromium } from "../../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const url = "http://127.0.0.1:18400";
const envText = fs.readFileSync(path.resolve(".env"), "utf-8");
const pwLine = envText.split(/\r?\n/).find((l) => l.startsWith("SENTINEL_BOOTSTRAP_TOKEN="));
const password = pwLine ? pwLine.split("=", 2)[1].trim() : "";

const outDir = path.resolve("evidence/phase02");
fs.mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch({
  executablePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  headless: true,
});

const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await context.newPage();

const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("response", (r) => {
  if (r.status() >= 500) errors.push(`HTTP ${r.status()} on ${r.url()}`);
});

await page.goto(url, { waitUntil: "networkidle" });
await page.fill('input[name="username"]', "admin");
await page.fill('input[name="password"]', password);
await page.click('button[type="submit"]');

await page.waitForSelector("text=Command Center", { timeout: 10000 });
await page.waitForSelector("text=CERT Polska Warning List", { timeout: 10000 });
// Ensure Mocha Light first, then toggle to Obsidian Dark
const initialTheme = await page.getAttribute("html", "data-theme");
if (initialTheme === "obsidian-dark") {
  await page.click('button[aria-label="Toggle theme"]');
  await page.waitForTimeout(200);
}
await page.screenshot({ path: path.join(outDir, "01_command_center_mocha_light.png") });

// Lookup 1.10.16.42
await page.click("text=Lookup 1.10.16.42");
await page.waitForSelector("text=1[.]10[.]16[.]42", { timeout: 10000 });
await page.screenshot({ path: path.join(outDir, "02_lookup_cidr_mocha_light.png") });

// Switch to Obsidian Dark
await page.click('button[aria-label="Toggle theme"]');
await page.waitForTimeout(250);
const themeAttr = await page.getAttribute("html", "data-theme");
if (themeAttr !== "obsidian-dark") throw new Error(`Expected obsidian-dark, got ${themeAttr}`);

// Navigate to Feed Center, Detection Center & Maintenance
await page.click("text=Feed Center");
await page.waitForSelector("text=CERT Polska Warning List", { timeout: 10000 });
await page.screenshot({ path: path.join(outDir, "03_feed_center_obsidian_dark.png") });

await page.click("text=Detection Center");
await page.waitForSelector("text=Validate & Save Draft", { timeout: 10000 });
await page.screenshot({ path: path.join(outDir, "04_detection_center_obsidian_dark.png") });

await page.click("text=Maintenance");
await page.waitForSelector("text=INSTALLED VERSION", { timeout: 10000 });
await page.screenshot({ path: path.join(outDir, "05_maintenance_obsidian_dark.png") });

// Test Ctrl+K Command Palette & Escape
await page.keyboard.press("Control+k");
await page.waitForSelector('[aria-label="Quick Lookup Command Palette"]', { timeout: 5000 });
await page.keyboard.press("Escape");

await browser.close();

if (errors.length > 0) {
  console.error("E2E ERRORS:", errors);
  process.exit(1);
}
console.log("PLAYWRIGHT_E2E_AND_SCREENSHOTS: PASS");
