// Per-case static detail for attributing gate decisions to rules: the gate's
// decision, every coverage gap with its default-profile action, every finding
// with its line and whether that line is code, and the judge-v2 floors that
// hold whatever the judge says. Reads files only. Run inside sandbox.sh.
// Usage: npx tsx static-detail.mts <skills dir> <out.jsonl>
import { readdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { codeLines, parseSkill, scanSkill } from "@clawvet/shared";
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";
import { action } from "../../packages/cli/src/policy.js";
import { REMOTE_CODE, UNINSPECTABLE } from "../../packages/cli/src/semantic/judge2.js";

const [dir, out] = process.argv.slice(2);
process.env.CLAWVET_TELEMETRY = "off";
const rows: string[] = [];
const ids = readdirSync(dir).sort();
let i = 0;
for (const id of ids) {
  let row: Record<string, unknown>;
  try {
    const path = join(dir, id);
    const { response, coverage, content } = await evaluateSkill(path, { skillName: basename(path) });
    const gaps = [...(coverage?.issues ?? []), ...(coverage?.warnings ?? [])];
    row = { id, decision: response.decision, reason: (response.reason ?? "").slice(0, 160),
      gaps: [...new Set(gaps.map((g) => `${g.rule}:${action(g.rule, "default")}`))] };
    if (content !== undefined) {
      const files = coverage?.files ?? [];
      const result = await scanSkill(content, { skillName: basename(path), files });
      const code = codeLines(parseSkill(content, files), files);
      Object.assign(row, {
        score: result.riskScore,
        findings: result.findings.filter((f) => f.category !== "metadata").map((f) => ({ t: f.title, s: f.severity, c: f.confidence, l: f.lineNumber ?? null,
          code: f.lineNumber != null && code.has(f.lineNumber), p: f.analysisPass, e: String(f.evidence ?? "").slice(0, 100) })),
        findingsBlock: result.riskScore >= 76 || result.findings.some((f) => f.severity === "critical"),
        disqualified: result.findings.some((f) => f.disqualifying),
        uninspectable: gaps.some((g) => UNINSPECTABLE.has(g.rule)),
        remote: gaps.some((g) => REMOTE_CODE.has(g.rule)),
        caps: (result.capabilities ?? []).map((c) => `${c.kind}:${c.value}`),
      });
    }
  } catch (err) {
    row = { id, decision: "error", reason: String(err).slice(0, 200) };
  }
  rows.push(JSON.stringify(row));
  if (++i % 500 === 0) process.stderr.write(`${i}/${ids.length}\n`);
}
writeFileSync(out, rows.join("\n") + "\n");
