// Writes every decision (surfaces.mts) for a list of skill folders, one JSON
// line each. Skills are read, never run. Called by scripts/decision-snapshot.mjs
// inside the no-network sandbox.
// Usage: npx tsx run.mts <list.jsonl of {id, dir}> <out.jsonl> <shard>/<shards>
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { surfaces } from "./surfaces.mjs";

const [list, out, shard] = process.argv.slice(2);
const [index, count] = shard.split("/").map(Number);
const rows: string[] = [];
const items = readFileSync(list, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { id: string; dir: string });
for (let i = index; i < items.length; i += count) {
  const { id, dir } = items[i];
  rows.push(JSON.stringify({ id, surfaces: await surfaces(dir, basename(dir)) }));
}
writeFileSync(out, rows.join("\n") + "\n");
