#!/usr/bin/env node
import * as nodeModule from "node:module";
import { readFileSync } from "node:fs";

// Minimal entry point so V8's compile cache is enabled before loading
// commander, @clawvet/shared, or any command chunks.

function readPackageVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf-8"));
    return pkg.version;
  } catch {
    return "0.0.0";
  }
}

const version = readPackageVersion();
const args = process.argv.slice(2);
if (args.length === 1 && (args[0] === "--version" || args[0] === "-V")) {
  process.stdout.write(`${version}\n`);
} else {
  // Reuse V8 bytecode across runs (Node 22.1+); NODE_DISABLE_COMPILE_CACHE=1 disables it.
  try { nodeModule.enableCompileCache?.(); } catch { /* fall back to uncached compile */ }
  const { runCli } = await import("./cli.js");
  runCli(version);
}
