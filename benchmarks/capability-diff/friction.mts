#!/usr/bin/env -S npx tsx
// The gate's decision on every cached ClawHub version (fetch-clawhub.mts), for
// the friction check: how many popular skills it blocks or asks about. Only
// read: nothing in a sample is executed. Run inside sandbox.sh.
//
//   npx tsx benchmarks/capability-diff/friction.mts <clawhub-cache> <out.jsonl>
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";

const [cache, out] = process.argv.slice(2);
const manifest: { slug: string; versions: string[] }[] = JSON.parse(readFileSync(join(cache, "manifest.json"), "utf8"));
const rows: string[] = [];
for (const { slug, versions } of manifest) {
  for (const version of versions) {
    const dir = join(cache, slug, version);
    if (!existsSync(join(dir, "SKILL.md"))) continue;
    const { response, coverage } = await evaluateSkill(dir, { skillName: slug.split("/").pop() });
    rows.push(JSON.stringify({ slug, version, decision: response.decision, findings: (response.findings ?? []).map((f) => `${f.severity}:${f.ruleId}`),
      gaps: [...new Set([...(coverage?.issues ?? []), ...(coverage?.warnings ?? [])].map((g) => g.rule))] }));
  }
}
writeFileSync(out, rows.join("\n") + "\n");
console.log(`${rows.length} versions -> ${out}`);
