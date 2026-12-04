// Record interactive 1280x720 walkthrough of Veyra -> docs/media/demo.mp4 + demo.webp.
// Uses Chromium CDP Page.startScreencast + ffmpeg + img2webp (matching 520pdf/tools/record-demo.mjs).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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
const MEDIA_DIR = path.resolve("docs/media");
const TMP_DIR = "/tmp/veyra-demo-record";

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

await fs.rm(TMP_DIR, { recursive: true, force: true });
await fs.mkdir(path.join(TMP_DIR, "raw"), { recursive: true });
await fs.mkdir(path.join(TMP_DIR, "webp"), { recursive: true });
await fs.mkdir(MEDIA_DIR, { recursive: true });

// Pre-warm RDAP cache for crisp demo latency
await fetch(`${BASE}/api/lookup/103.58.101.31`);

const executablePath = await ensureChromiumExecutable();
const browser = await chromium.launch({ headless: true, executablePath });
const rawDir = path.join(TMP_DIR, "raw");
const frames = [];
let endTimeMs = 0;

try {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  let frameSeq = 0;
  let writeChain = Promise.resolve();

  cdp.on("Page.screencastFrame", ({ data, metadata, sessionId }) => {
    const idx = frameSeq++;
    const ts = metadata.timestamp ? metadata.timestamp * 1000 : Date.now();
    const outPath = path.join(rawDir, `f_${String(idx).padStart(5, "0")}.png`);
    writeChain = writeChain.then(() => fs.writeFile(outPath, Buffer.from(data, "base64")));
    frames.push({ path: outPath, ts });
    cdp.send("Page.screencastFrameAck", { sessionId }).catch(() => {});
  });

  await page.goto(`${BASE}/ui?theme=light&ip=182.8.97.70`, { waitUntil: "networkidle" });
  await cdp.send("Page.startScreencast", {
    format: "png",
    maxWidth: 1280,
    maxHeight: 720,
    everyNthFrame: 1,
  });

  // Scene 1: Telkomsel ISP -> Biznet Gio Hosting + APNIC RDAP -> Starlink ID Satellite
  await page.waitForTimeout(850);
  await page.locator('.chip[data-ip="103.58.101.31"]').click();
  await page.waitForSelector("text=abuse@biznetgio.com", { timeout: 10000 });
  await page.waitForTimeout(950);
  await page.locator('.chip[data-ip="103.228.240.1"]').click();
  await page.waitForSelector("text=is_satellite: true", { timeout: 10000 });
  await page.waitForTimeout(950);

  // Scene 2: Google 8.8.8.8 -> cit-geoip compatibility tab
  await page.locator('.chip[data-ip="8.8.8.8"]').click();
  await page.waitForSelector("text=Mountain View", { timeout: 10000 });
  await page.waitForTimeout(650);
  await page.locator('[data-tab="cit"]').click();
  await page.waitForTimeout(850);

  // Scene 3: Batch Lookup (POST /api/lookup)
  await page.locator('[data-view="batch"]').click();
  await page.waitForTimeout(450);
  await page.locator("#batchRunBtn").click();
  await page.waitForSelector("text=Starlink", { timeout: 10000 });
  await page.waitForTimeout(1050);

  // Scene 4: Switch to Dark Copperplate theme -> Engine & 16 Feeds
  await page.locator("#themeToggle").click();
  await page.waitForTimeout(450);
  await page.locator('[data-view="engine"]').click();
  await page.waitForTimeout(1200);

  endTimeMs = frames.length ? frames[frames.length - 1].ts + 500 : 0;
  await cdp.send("Page.stopScreencast");
  await writeChain;
  await context.close();
} finally {
  await browser.close();
}

assert.ok(frames.length >= 10, `too few screencast frames (${frames.length})`);

const concatLines = ["ffconcat version 1.0"];
for (let i = 0; i < frames.length; i++) {
  const cur = frames[i];
  const nextTs = i + 1 < frames.length ? frames[i + 1].ts : endTimeMs;
  const durSec = Math.max(0.033, Math.min(2.5, (nextTs - cur.ts) / 1000));
  concatLines.push(`file '${cur.path}'`);
  concatLines.push(`duration ${durSec.toFixed(4)}`);
}
concatLines.push(`file '${frames[frames.length - 1].path}'`);
const concatPath = path.join(TMP_DIR, "frames.ffconcat");
await fs.writeFile(concatPath, concatLines.join("\n"));

const mp4Path = path.join(MEDIA_DIR, "demo.mp4");
const webpPath = path.join(MEDIA_DIR, "demo.webp");
const webpFramesDir = path.join(TMP_DIR, "webp");

execFileSync(
  "ffmpeg",
  [
    "-y",
    "-f",
    "concat",
    "-safe",
    "0",
    "-i",
    concatPath,
    "-vf",
    "fps=24,format=yuv420p",
    "-c:v",
    "libx264",
    "-movflags",
    "+faststart",
    "-crf",
    "24",
    mp4Path,
  ],
  { stdio: "inherit" },
);

execFileSync(
  "ffmpeg",
  ["-y", "-i", mp4Path, "-vf", "fps=10,scale=960:-1:flags=lanczos", `${webpFramesDir}/f_%04d.png`],
  { stdio: "inherit" },
);

const webpFrames = (await fs.readdir(webpFramesDir))
  .filter((f) => f.endsWith(".png"))
  .sort()
  .map((f) => path.join(webpFramesDir, f));
assert.ok(webpFrames.length > 0, "no webp frames extracted");

execFileSync(
  "img2webp",
  ["-loop", "0", "-d", "100", "-lossy", "-q", "72", "-m", "4", ...webpFrames, "-o", webpPath],
  { stdio: "inherit" },
);

const [mp4Stat, webpStat] = await Promise.all([fs.stat(mp4Path), fs.stat(webpPath)]);
console.log(
  `PASS: demo.mp4 ${(mp4Stat.size / 1024).toFixed(1)} KiB, demo.webp ${(webpStat.size / 1024).toFixed(1)} KiB (${webpFrames.length} frames)`,
);
await fs.rm(TMP_DIR, { recursive: true, force: true });
