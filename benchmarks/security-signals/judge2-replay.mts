// Judge v2 on a sample, without giving this process the network.
//   capture: static scan, evidence packet, and the exact v2 prompt per skill.
//   replay:  parse the stored reply with ClawVet's v2 parser and classify.
// Reads files only. Run both modes inside the no-network sandbox.
// Usage: npx tsx judge2-replay.mts capture|replay <skills dir> <out dir>
import { mkdirSync, readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename, join } from "node:path";
import { scanSkill } from "@clawvet/shared";
import { assembleSkill } from "../../packages/cli/src/assemble.js";
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";
import { buildEvidence, buildPromptV2, classifyV2, combineParts, parseVerdictV2, splitBundle, type Action } from "../../packages/cli/src/semantic/judge2.js";

const [mode, dir, out] = process.argv.slice(2);
process.env.CLAWVET_TELEMETRY = "off";
mkdirSync(join(out, "prompts"), { recursive: true });
const key = (user: string) => createHash("sha256").update(user.replace(/CLAWVET_UNTRUSTED_[0-9a-f]{32}/g, "B")).digest("hex");
const rows: string[] = [];
for (const id of readdirSync(dir).sort()) {
  const path = join(dir, id);
  const assembly = assembleSkill(path);
  const result = await scanSkill(assembly.content, { skillName: basename(path), files: assembly.coverage.files });
  const gaps = [...assembly.coverage.issues, ...assembly.coverage.warnings];
  const evidence = buildEvidence(result, gaps, { content: assembly.content, files: assembly.coverage.files });
  const { parts, truncated } = splitBundle(assembly.content, 60_000, evidence);
  // One prompt and one reply per part; a skill in one part keeps the plain name.
  const file = (i: number) => (parts.length === 1 ? `${id}.json` : `${id}.part${i + 1}.json`);
  if (mode === "capture") {
    parts.forEach((part, i) => {
      const prompt = buildPromptV2(part.content, truncated, part.evidence);
      writeFileSync(join(out, "prompts", file(i)), JSON.stringify({ id, key: key(prompt.user), system: prompt.system, user: prompt.user }));
    });
    continue;
  }
  const staticAction = (await evaluateSkill(path)).response.decision as Action;
  const disqualified = result.findings.some((f) => f.disqualifying);
  let judgment, error: string | undefined;
  const replies = parts.map((_, i) => join(out, "replies", file(i)));
  if (replies.every((r) => existsSync(r))) {
    try { judgment = combineParts(parts.map((part, i) => parseVerdictV2(JSON.parse(readFileSync(replies[i], "utf8")).text, part.content, part.evidence, undefined, assembly.content))); }
    catch (err) { error = String(err).slice(0, 120); }
  } else error = "no reply";
  const findingsBlock = result.riskScore >= 76 || result.findings.some((f) => f.severity === "critical");
  // Without a judgment the gate asks where the static decision would allow.
  const c = classifyV2({ judgment, truncated, staticAction, disqualified, gaps, evidence, findingsBlock });
  rows.push(JSON.stringify({ id, verdict: c.verdict, action: !judgment && c.action === "allow" ? "warn" : c.action, why: c.why, raw: judgment?.verdict, staticAction,
    evidence: evidence.length, reviews: judgment?.reviews.length, cleared: judgment?.reviews.filter((r) => r.expected && r.grounded).length,
    grounded: judgment?.grounded, truncated, parts: parts.length, error }));
}
if (mode === "replay") writeFileSync(join(out, "replay.jsonl"), rows.join("\n") + "\n");
