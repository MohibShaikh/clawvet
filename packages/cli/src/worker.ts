import { readFileSync, statSync } from "node:fs";
import * as nodeModule from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import { parentPort } from "node:worker_threads";
import type { Outcome } from "./outcome.js";

// The other end of client.ts. One request at a time, one reply for each.

export interface CheckResult extends Outcome {
  /** The skill's own name for itself: untrusted, with control characters removed. */
  name: string;
  /** The folder that was checked. */
  path: string;
  grade: string;
  score: number;
  /** The ClawVet that checked it. */
  clawvet: string;
}
export type WorkerReply = { ok: true; result?: CheckResult; print?: string; same?: boolean } | { ok: false; code: "not_a_skill" | "crashed"; message: string };

try { nodeModule.enableCompileCache?.(); } catch { /* slower to load, nothing else */ }
const version = (() => { try { return String(JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version); } catch { return "unknown"; } })();

async function check(path: string, known?: string): Promise<WorkerReply> {
  const full = resolve(path);
  const isFile = (p: string) => { try { return statSync(p).isFile(); } catch { return false; } };
  const file = isFile(full) && basename(full).toLowerCase() === "skill.md" ? full : join(full, "SKILL.md");
  if (!isFile(file)) return { ok: false, code: "not_a_skill", message: "There is no SKILL.md at that path." };
  const { fingerprint } = await import("./fingerprint.js");
  const before = fingerprint(dirname(file)), key = (content: string) => `${content} ${file}`;
  if (known && before && known === key(before.content)) return { ok: true, same: true };
  const [{ scanLocalSkill }, { plain, scanOutcome }, { dataflowElsewhere }] = await Promise.all([import("./local-scan.js"), import("./outcome.js"), import("./parallel.js")]);
  // The client keeps results by path, so skip the scanner's own cache.
  const result = await scanLocalSkill(file, { skillName: basename(dirname(file)), skipCache: true, dataflowElsewhere });
  // Keep the result only if nothing moved while the scan was reading.
  const print = before && fingerprint(dirname(file), true)?.stamp === before.stamp ? key(before.content) : undefined;
  return { ok: true, print, result: { ...scanOutcome(result), name: plain(String(result.skillName ?? ""), 120) || basename(dirname(file)), path: dirname(file),
    grade: result.riskGrade, score: Math.round(result.riskScore), clawvet: version } };
}
async function warm(): Promise<WorkerReply> {
  const [{ prepareShellFacts, prepareCodeFacts }] = await Promise.all([import("@clawvet/shared"), import("./local-scan.js"), import("./outcome.js"), import("./fingerprint.js")]);
  await Promise.all([prepareShellFacts(), prepareCodeFacts()]);
  return { ok: true };
}

parentPort?.on("message", ({ path, known }: { path?: string; known?: string }) => {
  (path === undefined ? warm() : check(path, known))
    .catch((err): WorkerReply => ({ ok: false, code: "crashed", message: `The scan failed: ${err instanceof Error ? err.message : "unknown error"}` }))
    .then((reply) => parentPort!.postMessage(reply));
});
