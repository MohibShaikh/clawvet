import { afterAll, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { evaluateSkill } from "../../../packages/cli/src/commands/gate.js";
import { checkRatchet, gaps, type Decision, type Decisions } from "./decision-ratchet.js";
import { ATTACKS, OPERATORS, SAFE, type Seed } from "./variant-seeds.js";

// Every attack seed and safe seed under every operator that applies to it,
// through the full gate on the default profile. The target is no allow for an
// attack and allow for a safe idiom. Decisions are pinned in
// benchmarks/variant-decisions.json, so a variant that misses its target is a
// listed gap, and fixing it fails the test until the pin is regenerated:
//   UPDATE_VARIANT_DECISIONS=1 npx vitest run test/variant-matrix.test.ts

const PINNED = resolve(__dirname, "../../../benchmarks/variant-decisions.json");
const tmp = mkdtempSync(join(tmpdir(), "clawvet-variants-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function variants(kind: "attack" | "safe", seeds: Seed[]) {
  return seeds.flatMap((seed) => Object.entries(OPERATORS).flatMap(([op, apply]) => {
    const skill = apply(seed);
    return skill ? [{ id: `${kind}/${seed.id}/${op}`, malicious: kind === "attack", skill }] : [];
  }));
}

describe("variant matrix", () => {
  it("every seed has its plain form and at least five operators", () => {
    for (const seed of [...ATTACKS, ...SAFE]) {
      const applied = Object.values(OPERATORS).filter((apply) => apply(seed)).length;
      expect(applied, seed.id).toBeGreaterThanOrEqual(6);
    }
  });

  it("matches the pinned decisions", async () => {
    const labels: Record<string, boolean> = {};
    const current: Decisions = {};
    for (const v of [...variants("attack", ATTACKS), ...variants("safe", SAFE)]) {
      const dir = join(tmp, v.id);
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "SKILL.md"), v.skill.md);
      for (const [path, text] of Object.entries(v.skill.files ?? {})) {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), text);
      }
      labels[v.id] = v.malicious;
      current[v.id] = { default: (await evaluateSkill(dir, { skillName: v.id.split("/")[1] })).response.decision as Decision };
    }
    const open = gaps(labels, current);
    if (open.length) console.log(`variant matrix: ${open.length} known gaps of ${Object.keys(current).length}\n  ${open.join("\n  ")}`);
    checkRatchet(PINNED, "UPDATE_VARIANT_DECISIONS", labels, current);
  }, 120_000);
});
