#!/usr/bin/env node
import * as nodeModule from "node:module";
import { setFlagsFromString } from "node:v8";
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
  // V8 recompiles the parsers with its slow optimizing compiler while they run,
  // and Node does not exit until that is done: 0.8 s after the report was
  // printed. Only `serve` lives long enough to gain from it.
  if (args[0] !== "serve") {
    setFlagsFromString("--no-wasm-dynamic-tiering");
    setFlagsFromString("--no-wasm-tier-up");
  }
  // Agents run the two hooks on every tool call, and almost none of those
  // calls touch a skill or hook config. Turn those away before commander and
  // the scanner load; the rest go to the command with the stdin already read.
  const filter = await import("./hook-filter.js");
  const hook = filter.hookInvocation(args);
  if (hook?.hook === "pretool-hook") {
    let input: Awaited<ReturnType<typeof filter.readPreToolStdin>> | undefined;
    try { input = await filter.readPreToolStdin(); } catch { /* the hook prints nothing for unreadable stdin */ }
    if (input && filter.preToolNeedsGate(input)) {
      const { preToolHookCommand } = await import("./commands/pretool.js");
      await preToolHookCommand({ agent: hook.agent as "claude" | "codex", preread: input });
    }
  } else if (hook?.hook === "claude-hook") {
    const raw = await filter.readClaudeHookStdin();
    if (raw && filter.claudeHookNeedsScan(raw, hook.agent)) {
      const { claudeHookCommand } = await import("./commands/init.js");
      await claudeHookCommand({ agent: hook.agent, preread: raw });
    }
  } else {
    const { runCli } = await import("./cli.js");
    runCli(version);
  }
}
