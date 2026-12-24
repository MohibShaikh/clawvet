// Judge v2 on a sample, without giving this process the network.
//   capture: static scan, evidence packet, and the exact v2 prompt per skill.
//   replay:  parse the stored reply with ClawVet's v2 parser and classify.
// JUDGE=narrow does both for the narrow judge instead of v2.
// Reads files only. Run both modes inside the no-network sandbox.
// Usage: npx tsx judge2-replay.mts capture|replay <skills dir> <out dir>
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename, join } from "node:path";
import { prepareShellFacts, scanSkill } from "@clawvet/shared";
import { assembleSkill, assembleWithFacts, judgeContent, judgeFiles } from "../../packages/cli/src/assemble.js";
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";
import { buildEvidence, buildPromptV2, classifyV2, combineParts, parseVerdictV2, splitBundle, type Action } from "../../packages/cli/src/semantic/judge2.js";
import { narrowFloors } from "../../packages/cli/src/semantic/narrow-floors.js";
import { buildNarrowPrompt, parseNarrow } from "../../packages/cli/src/semantic/narrow-judge.js";

const [mode, dir, out] = process.argv.slice(2);
const [build, parse] = process.env.JUDGE === "narrow" ? [buildNarrowPrompt, parseNarrow] : [buildPromptV2, parseVerdictV2];
process.env.CLAWVET_TELEMETRY = "off";
await prepareShellFacts();
mkdirSync(join(out, "prompts"), { recursive: true });
// Both halves: two judges can send the same user text under different instructions.
const key = ({ system, user }: { system: string; user: string }) => createHash("sha256").update(`${system}\n${user}`.replace(/CLAWVET_UNTRUSTED_[0-9a-f]{32}/g, "B")).digest("hex");
const rows: string[] = [];
for (const id of readdirSync(dir).sort()) {
  const path = join(dir, id);
  const assembly = await assembleWithFacts(() => assembleSkill(path));
  const result = await scanSkill(assembly.content, { skillName: basename(path), files: assembly.coverage.files });
  const gaps = [...assembly.coverage.issues, ...assembly.coverage.warnings];
  const evidence = buildEvidence(result, gaps, { content: assembly.content, files: assembly.coverage.files });
  // The narrow judge also reads the files nothing names.
  const content = process.env.JUDGE === "narrow" ? judgeContent(assembly) : assembly.content;
  const { parts, truncated } = splitBundle(content, 60_000, evidence);
  // One prompt and one reply per part. An encoded name has no "#", so no skill's
  // name can be another's part.
  const file = (i: number) => `${encodeURIComponent(id)}${parts.length === 1 ? "" : `#part${i + 1}`}.json`;
  if (mode === "capture") {
    parts.forEach((part, i) => {
      const prompt = build(part.content, truncated, part.evidence);
      writeFileSync(join(out, "prompts", file(i)), JSON.stringify({ id, key: key(prompt), system: prompt.system, user: prompt.user }));
    });
    continue;
  }
  const staticAction = (await evaluateSkill(path)).response.decision as Action;
  const disqualified = result.findings.some((f) => f.disqualifying);
  let judgment, error: string | undefined;
  const replies = parts.map((_, i) => join(out, "replies", file(i)));
  // A reply answers the prompt it was asked with. One left from another judge
  // is no reply. ANY_PROMPT=1
  // scores saved replies against changed rules, when the question barely moved.
  // Neither is one cut short while it was written.
  const saved = (r: string) => { try { return JSON.parse(readFileSync(r, "utf8")); } catch { return undefined; } };
  const answers = (r: string, part: (typeof parts)[number]) => { const reply = saved(r);
    return !!reply && (!!process.env.ANY_PROMPT || reply.key === key(build(part.content, truncated, part.evidence))); };
  if (replies.every((r, i) => answers(r, parts[i]))) {
    try { judgment = combineParts(parts.map((part, i) => parse(JSON.parse(readFileSync(replies[i], "utf8")).text, part.content, part.evidence, undefined, content)), parts); }
    catch (err) { error = String(err).slice(0, 120); }
  } else error = "no reply";
  const findingsBlock = result.riskScore >= 76 || result.findings.some((f) => f.severity === "critical");
  // Without a judgment the gate asks where the static decision would allow.
  const c = classifyV2({ judgment, truncated, staticAction, disqualified, gaps, evidence, findingsBlock, floors: process.env.JUDGE === "narrow" ? narrowFloors(judgeFiles(assembly)) : [] });
  rows.push(JSON.stringify({ id, verdict: c.verdict, action: !judgment && c.action === "allow" ? "warn" : c.action, why: c.why, raw: judgment?.verdict, staticAction,
    evidence: evidence.length, reviews: judgment?.reviews.length, cleared: judgment?.reviews.filter((r) => r.expected && r.grounded).length,
    grounded: judgment?.grounded, truncated, parts: parts.length, error }));
}
if (mode === "replay") writeFileSync(join(out, "replay.jsonl"), rows.join("\n") + "\n");
