// The result `clawvet scan` gives each skill (attack, review or clear), offline, as JSON lines.
// Reads files only. Usage: npx tsx outcomes.mts <skills dir> [shard i/n]
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { scanLocalSkill } from "../../packages/cli/src/local-scan.js";
import { scanOutcome } from "../../packages/cli/src/outcome.js";

process.env.CLAWVET_TELEMETRY = "off";
const [dir, shard = "0/1"] = process.argv.slice(2);
const [at, of] = shard.split("/").map(Number);
for (const [n, id] of readdirSync(dir).sort().entries()) {
  if (n % of !== at) continue;
  const result = await scanLocalSkill(join(dir, id, "SKILL.md"), { skillName: id });
  console.log(JSON.stringify({ id, ...scanOutcome(result), status: result.status }));
}
