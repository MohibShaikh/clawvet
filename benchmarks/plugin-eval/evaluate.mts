#!/usr/bin/env -S npx tsx
// Runs the gate's plugin decision (evaluateSkill with target "plugin") over a
// directory of unpacked plugins and writes one JSON line per plugin: decision,
// the coverage rules and findings behind it, and wall time. Plugins are only
// read; nothing in one is executed or installed. Run it in the no-network
// sandbox (benchmarks/capability-diff/sandbox.sh), never on the host.
//
// Usage: npx tsx evaluate.mts <dir of plugins> <out.jsonl>
// Each child of <dir> is a plugin root, or holds exactly one (an npm tarball
// unpacks to package/).
import { readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";
import { detectPlugin } from "../../packages/cli/src/plugin.js";
import { applyProfile } from "../../packages/cli/src/policy.js";

const [plugins, out] = process.argv.slice(2);
const lines: string[] = [];
for (const name of readdirSync(plugins).sort()) {
  let dir = join(plugins, name);
  if (!statSync(dir).isDirectory()) continue;
  if (!detectPlugin(dir)) {
    const kids = readdirSync(dir).filter((k) => statSync(join(dir, k)).isDirectory());
    if (kids.length === 1) dir = join(dir, kids[0]);
  }
  const info = detectPlugin(dir);
  const started = process.hrtime.bigint();
  const { response, coverage, content } = await evaluateSkill(dir, { skillName: name, target: "plugin" });
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  const gaps = coverage ? applyProfile(coverage) : { block: [], ask: [] };
  lines.push(JSON.stringify({
    name, format: info?.format ?? null, decision: response.decision, ms: Math.round(ms),
    bytes: content?.length ?? 0, files: coverage?.files.length ?? 0,
    block: gaps.block.map((i) => `${i.rule} ${i.path}${i.source ? ` <- ${i.source}` : ""}`), ask: gaps.ask.map((i) => `${i.rule} ${i.path}${i.source ? ` <- ${i.source}` : ""}`),
    findings: (response.findings ?? []).filter((f) => f.severity !== "info").map((f) => `${f.severity} ${f.ruleId} ${f.file ?? ""}:${f.line ?? ""}`),
    reason: response.reason,
  }));
  process.stderr.write(`${response.decision.padEnd(5)} ${String(Math.round(ms)).padStart(6)} ms  ${name}\n`);
}
writeFileSync(out, lines.join("\n") + "\n");
