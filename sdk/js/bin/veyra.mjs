#!/usr/bin/env node
// Wrapper so `bunx @aphelion31/veyra` / `npx @aphelion31/veyra` downloads & runs the matching GitHub Release binary.
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const VERSION = "1.3.0";
const REPO = "aphelion31/veyra";

function resolveTarget() {
  const archMap = { x64: "x86_64", arm64: "aarch64" };
  const arch = archMap[process.arch];
  if (!arch) throw new Error(`Unsupported CPU architecture: ${process.arch}`);
  if (process.platform === "linux") return `veyra-v${VERSION}-${arch}-unknown-linux-gnu.tar.gz`;
  if (process.platform === "darwin") return `veyra-v${VERSION}-${arch}-apple-darwin.tar.gz`;
  if (process.platform === "win32" && arch === "x86_64") return `veyra-v${VERSION}-x86_64-pc-windows-msvc.zip`;
  throw new Error(`Unsupported platform: ${process.platform}/${process.arch}`);
}

async function ensureBinary() {
  const binName = process.platform === "win32" ? "veyra.exe" : "veyra";
  const cacheDir = path.join(os.homedir(), ".cache", "veyra", `v${VERSION}`);
  const binPath = path.join(cacheDir, binName);
  if (fs.existsSync(binPath)) return binPath;

  const asset = resolveTarget();
  const url = `https://github.com/${REPO}/releases/download/v${VERSION}/${asset}`;
  console.error(`[veyra] downloading ${url}...`);
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`Failed to download ${url}: HTTP ${res.status}`);

  fs.mkdirSync(cacheDir, { recursive: true });
  const archive = path.join(cacheDir, asset);
  fs.writeFileSync(archive, Buffer.from(await res.arrayBuffer()));

  if (asset.endsWith(".tar.gz")) {
    execFileSync("tar", ["-xzf", archive, "-C", cacheDir]);
  } else {
    execFileSync("powershell", ["-NoProfile", "-Command", `Expand-Archive -Path '${archive}' -DestinationPath '${cacheDir}' -Force`]);
  }
  fs.rmSync(archive, { force: true });
  if (process.platform !== "win32") fs.chmodSync(binPath, 0o755);
  return binPath;
}

const bin = await ensureBinary();
const res = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
process.exit(res.status ?? 1);
