// What the narrow judge's floors and extra reading cost, without a model: which
// skills a floor would ask about, and which are too long to read in full.
// Usage: npx tsx floors-price.mts <skills dir>
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { prepareShellFacts, scanSkill } from "@clawvet/shared";
import { assembleSkill, assembleWithFacts, judgeContent, judgeFiles } from "../../packages/cli/src/assemble.js";
import { splitBundle } from "../../packages/cli/src/semantic/judge2.js";
import { narrowFloors } from "../../packages/cli/src/semantic/narrow-floors.js";

process.env.CLAWVET_TELEMETRY = "off";
await prepareShellFacts();
for (const id of readdirSync(process.argv[2]).sort()) {
  const a = await assembleWithFacts(() => assembleSkill(join(process.argv[2], id)));
  const r = await scanSkill(a.content, { skillName: id, files: a.coverage.files });
  const all = judgeContent(a), before = splitBundle(a.content, 60_000, []), after = splitBundle(all, 60_000, []);
  console.log(JSON.stringify({ id, floors: narrowFloors(judgeFiles(a)), chars: [a.content.length, all.length], parts: [before.parts.length, after.parts.length], truncated: [before.truncated, after.truncated] }));
}
