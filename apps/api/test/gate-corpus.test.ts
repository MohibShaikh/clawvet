import { afterAll, describe, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { evaluateSkill } from "../../../packages/cli/src/commands/gate.js";
import { checkRatchet, type Decision, type Decisions } from "./decision-ratchet.js";

// The gate's decision on every committed benchmark fixture, pinned in
// benchmarks/gate-decisions.json. ci-bench.mjs checks the scanner's score;
// this checks what a user gets: allow, warn or block, after coverage and the
// profile. A fixture that misses its target (malicious allowed, safe stopped)
// is a known gap and stays pinned at its current decision until it is fixed.
//   UPDATE_GATE_DECISIONS=1 npx vitest run test/gate-corpus.test.ts

const BENCH = resolve(__dirname, "../../../benchmarks");
const SETS = [
  { dir: "malicious", malicious: true },
  { dir: "benign", malicious: false },
  { dir: "hard-negatives", malicious: false },
  // Original safe skills written to match the patterns behind benign
  // false positives on the tuning sets. Not in ci-bench.mjs.
  { dir: "synthetic-benign", malicious: false },
];
const PROFILES = ["default", "strict"] as const;

const tmp = mkdtempSync(join(tmpdir(), "clawvet-gate-corpus-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe("gate decisions on the committed corpus", () => {
  it("match the pinned ratchet in both profiles", async () => {
    const labels: Record<string, boolean> = {};
    const current: Decisions = {};
    for (const { dir, malicious } of SETS) {
      for (const name of readdirSync(join(BENCH, dir)).sort()) {
        let skillDir = join(BENCH, dir, name);
        if (!existsSync(join(skillDir, "SKILL.md"))) {
          // Malicious fixtures are base64 so the tree does not trip antivirus.
          const text = Buffer.from(readFileSync(join(skillDir, "SKILL.md.b64"), "utf8"), "base64").toString("utf8");
          skillDir = join(tmp, dir, name);
          mkdirSync(skillDir, { recursive: true });
          writeFileSync(join(skillDir, "SKILL.md"), text);
        }
        const id = `${dir}/${name}`;
        labels[id] = malicious;
        current[id] = {};
        for (const profile of PROFILES) {
          current[id][profile] = (await evaluateSkill(skillDir, { profile, skillName: name })).response.decision as Decision;
        }
      }
    }
    checkRatchet(join(BENCH, "gate-decisions.json"), "UPDATE_GATE_DECISIONS", labels, current);
  }, 120_000);
});
