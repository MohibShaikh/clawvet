// Why ClawVet stops real skills, without a judge: decision, blocking gaps and serious findings per skill, as JSON lines.
// Reads files only. Usage: npx tsx real-why.mts <skills dir> [shard i/n]
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { prepareShellFacts, scanSkill } from "@clawvet/shared";
import { assembleSkill, assembleWithFacts } from "../../packages/cli/src/assemble.js";
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";
import { RULES } from "../../packages/cli/src/policy.js";

process.env.CLAWVET_TELEMETRY = "off";
// As the gate does: without the parser the first skill is read less closely.
await prepareShellFacts();
const [dir, shard = "0/1"] = process.argv.slice(2);
const [at, of] = shard.split("/").map(Number);
for (const [n, id] of readdirSync(dir).sort().entries()) {
  if (n % of !== at) continue;
  const path = join(dir, id), a = await assembleWithFacts(() => assembleSkill(path));
  const r = await scanSkill(a.content, { skillName: id, files: a.coverage.files });
  const text = a.content.split("\n");
  const { response } = await evaluateSkill(path);
  console.log(JSON.stringify({ id, action: response.decision, score: r.riskScore, disqualified: r.findings.some((f) => f.disqualifying),
    gaps: [...a.coverage.issues, ...a.coverage.warnings].map((g) => ({ rule: g.rule, level: RULES[g.rule]?.default, path: g.path.slice(0, 160), source: g.source, line: g.line })),
    findings: r.findings.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => ({ severity: f.severity, title: f.title, evidence: (f.evidence ?? "").slice(0, 160), code: f.lineNumber ? text[f.lineNumber - 1]?.trim().slice(0, 240) : undefined })) }));
}
