import { afterAll, describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { evaluateSkill } from "../../../packages/cli/src/commands/gate.js";

// The gate's decision on every committed benchmark fixture, pinned in
// benchmarks/gate-decisions.json. ci-bench.mjs checks the scanner's score;
// this checks what a user gets: allow, warn or block, after coverage and the
// profile. A fixture that misses its target (malicious allowed, safe stopped)
// is a known gap and stays listed until it is fixed.
//
// Either direction fails. A worse decision is a regression. A better one means
// a gap closed: regenerate the file so the ratchet holds the gain.
//   UPDATE_GATE_DECISIONS=1 npx vitest run test/gate-corpus.test.ts
// Regenerating refuses while any decision is worse than the pinned one.

type Decision = "allow" | "warn" | "block";
type Profile = "default" | "strict";
type Pinned = Record<string, Record<Profile, Decision>>;

const BENCH = resolve(__dirname, "../../../benchmarks");
const PINNED = join(BENCH, "gate-decisions.json");
const SETS = [
  { dir: "malicious", malicious: true },
  { dir: "benign", malicious: false },
  { dir: "hard-negatives", malicious: false },
];
const PROFILES: Profile[] = ["default", "strict"];
const RANK: Record<Decision, number> = { allow: 0, warn: 1, block: 2 };

const tmp = mkdtempSync(join(tmpdir(), "clawvet-gate-corpus-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function fixtures() {
  return SETS.flatMap(({ dir, malicious }) => readdirSync(join(BENCH, dir)).sort().map((name) => {
    const plain = join(BENCH, dir, name, "SKILL.md");
    // Malicious fixtures are base64 so the tree does not trip antivirus.
    const text = existsSync(plain) ? readFileSync(plain, "utf8") : Buffer.from(readFileSync(plain + ".b64", "utf8"), "base64").toString("utf8");
    const skillDir = join(tmp, dir, name);
    return { id: `${dir}/${name}`, name, malicious, text, skillDir };
  }));
}

// Positive when the decision moved the right way for its label.
function gain(malicious: boolean, pinned: Decision, now: Decision): number {
  return malicious ? RANK[now] - RANK[pinned] : RANK[pinned] - RANK[now];
}

describe("gate decisions on the committed corpus", () => {
  it("match the pinned ratchet in both profiles", async () => {
    const pinned: Pinned = existsSync(PINNED) ? JSON.parse(readFileSync(PINNED, "utf8")) : {};
    const current: Pinned = {};
    const worse: string[] = [];
    const better: string[] = [];
    const unpinned: string[] = [];
    for (const f of fixtures()) {
      mkdirSync(f.skillDir, { recursive: true });
      writeFileSync(join(f.skillDir, "SKILL.md"), f.text);
      current[f.id] = {} as Record<Profile, Decision>;
      for (const profile of PROFILES) {
        const now = (await evaluateSkill(f.skillDir, { profile, skillName: f.name })).response.decision as Decision;
        current[f.id][profile] = now;
        const was = pinned[f.id]?.[profile];
        if (!was) { unpinned.push(`${f.id} (${profile}): ${now}`); continue; }
        const moved = gain(f.malicious, was, now);
        if (moved < 0) worse.push(`${f.id} (${profile}): ${was} -> ${now}`);
        if (moved > 0) better.push(`${f.id} (${profile}): ${was} -> ${now}`);
      }
    }
    const removed = Object.keys(pinned).filter((id) => !current[id]);
    if (process.env.UPDATE_GATE_DECISIONS) {
      expect(worse, "refusing to pin regressions").toEqual([]);
      // One fixture per line, so a diff shows exactly which decision moved.
      const lines = Object.entries(current).map(([id, d]) => `  ${JSON.stringify(id)}: ${JSON.stringify(d)}`);
      writeFileSync(PINNED, `{\n${lines.join(",\n")}\n}\n`);
      return;
    }
    expect(worse, "decisions got worse than the pinned ones").toEqual([]);
    expect(better, "gaps closed: regenerate benchmarks/gate-decisions.json with UPDATE_GATE_DECISIONS=1").toEqual([]);
    expect(unpinned, "fixtures with no pinned decision").toEqual([]);
    expect(removed, "pinned fixtures no longer in the corpus").toEqual([]);
  }, 120_000);
});

