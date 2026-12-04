// Capture 1440x900 2x Retina screenshots of Veyra Console UI into docs/screenshots/.
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";

const require = createRequire(import.meta.url);
const playwrightPath =
  process.env.PLAYWRIGHT_PATH ||
  path.resolve(
    path.dirname(process.execPath),
    "../lib/node_modules/@playwright/mcp/node_modules/playwright",
  );
const { chromium } = require(playwrightPath);

const BASE = process.env.BASE || "http://127.0.0.1:8080";
const OUT_DIR = path.resolve("docs/screenshots");

async function ensureChromiumExecutable() {
  if (process.env.CHROMIUM_PATH) return process.env.CHROMIUM_PATH;
  const home = process.env.HOME || "";
  const candidates = [
    `${home}/Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell`,
    `${home}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ];
  for (const p of candidates) {
    try {
      await fs.access(p);
      return p;
    } catch {}
  }
  return undefined;
}

await fs.mkdir(OUT_DIR, { recursive: true });
const executablePath = await ensureChromiumExecutable();
const browser = await chromium.launch({ headless: true, executablePath });

try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
  });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  // 1. Light Console — Biznet Gio VPS w/ APNIC RDAP
  await page.goto(`${BASE}/ui?theme=light&ip=103.58.101.31`, { waitUntil: "networkidle" });
  await page.locator("#asnBox").getByText("abuse@biznetgio.com").waitFor({ timeout: 10000 });
  await page.waitForTimeout(250);
  await page.screenshot({ path: path.join(OUT_DIR, "console-light.png") });

  // 2. Dark Console — Starlink ID satellite route
  await page.goto(`${BASE}/ui?theme=dark&ip=103.228.240.1`, { waitUntil: "networkidle" });
  await page.locator("#flagBox").getByText("is_satellite: true").waitFor({ timeout: 10000 });
  await page.waitForTimeout(250);
  await page.screenshot({ path: path.join(OUT_DIR, "console-dark.png") });

  // 3. cit-geoip compatibility tab on 8.8.8.8
  await page.goto(`${BASE}/ui?theme=light&ip=8.8.8.8`, { waitUntil: "networkidle" });
  await page.locator("#geoBox").getByText("Mountain View").waitFor({ timeout: 10000 });
  await page.locator('[data-tab="cit"]').click();
  await page.locator("#rawOutput").getByText("asnOrganization").waitFor({ timeout: 5000 });
  await page.waitForTimeout(200);
  await page.screenshot({ path: path.join(OUT_DIR, "cit-geoip-compat.png") });

  // 4. Batch Lookup table
  await page.locator('[data-view="batch"]').click();
  await page.locator("#batchRunBtn").click();
  await page.locator("#batchBody").getByText("Starlink").waitFor({ timeout: 10000 });
  await page.waitForTimeout(200);
  await page.screenshot({ path: path.join(OUT_DIR, "bulk-lookup.png") });

  // 5. Engine & 16 Feeds telemetry (Dark)
  await page.locator("#themeToggle").click();
  await page.locator('[data-view="engine"]').click();
  await page.locator("#feedGrid").getByText("450,974").waitFor({ timeout: 5000 });
  await page.waitForTimeout(250);
  await page.screenshot({ path: path.join(OUT_DIR, "engine-telemetry.png") });

  if (errors.length) {
    throw new Error(`Console errors: ${errors.join("; ")}`);
  }
  console.log("PASS: captured 5 retina screenshots into docs/screenshots/");
} finally {
  await browser.close();
}
