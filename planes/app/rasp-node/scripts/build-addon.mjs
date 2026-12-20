#!/usr/bin/env node
/**
 * Builds the `xdr-appsec-ffi` Node-API v8 native addon (`xdr_rasp.node`) using an isolated
 * Cargo target directory (`target/node-napi-build`) so the default workspace `target/release`
 * artifacts are never disturbed.
 */

import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "../../../..");

const isDebug = process.argv.includes("--debug");
const profileDir = isDebug ? "debug" : "release";
const targetDir = path.join(repoRoot, "target", "node-napi-build");
const outPath = process.env.XDR_RASP_ADDON_OUT
  ? path.resolve(process.env.XDR_RASP_ADDON_OUT)
  : path.join(repoRoot, "target", "node-addon", "xdr_rasp.node");

function cdylibFilename() {
  if (process.platform === "darwin") {
    return "libxdr_appsec_ffi.dylib";
  }
  if (process.platform === "win32") {
    return "xdr_appsec_ffi.dll";
  }
  return "libxdr_appsec_ffi.so";
}

const cargoArgs = [
  "build",
  "-p",
  "xdr-appsec-ffi",
  "--features",
  "node-napi",
  "--target-dir",
  targetDir,
];
if (!isDebug) {
  cargoArgs.push("--release");
}

const env = { ...process.env };
if (process.platform === "darwin") {
  // Node-API symbols (`napi_*`) are resolved dynamically by the host `node` process on macOS.
  const darwinFlags = "-C link-arg=-undefined -C link-arg=dynamic_lookup";
  env.RUSTFLAGS = env.RUSTFLAGS ? `${env.RUSTFLAGS} ${darwinFlags}` : darwinFlags;
}

const result = spawnSync("cargo", cargoArgs, {
  cwd: repoRoot,
  env,
  stdio: "inherit",
});

if (result.error) {
  console.error(`[xdr-rasp-node] failed to spawn cargo: ${result.error.message}`);
  process.exit(1);
}
if (result.status !== 0) {
  process.exit(result.status ?? 1);
}

const builtLib = path.join(targetDir, profileDir, cdylibFilename());
if (!existsSync(builtLib)) {
  console.error(`[xdr-rasp-node] expected cdylib not found at ${builtLib}`);
  process.exit(1);
}

mkdirSync(path.dirname(outPath), { recursive: true });
copyFileSync(builtLib, outPath);
console.log(`[xdr-rasp-node] built Node-API v8 addon -> ${outPath}`);
