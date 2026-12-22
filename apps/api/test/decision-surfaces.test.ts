import { afterAll, describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { surfaces } from "../../../benchmarks/decision-snapshot/surfaces.mjs";

// Every decision on every committed fixture: gate and scan, both profiles, and
// the judge with canned replies. gate-corpus.test.ts says whether the gate got
// better or worse. This one says whether anything moved at all, including the
// paths no benchmark covers. After an intended change, regenerate and read the diff:
//   UPDATE_DECISION_SURFACES=1 npx vitest run test/decision-surfaces.test.ts

const BENCH = resolve(__dirname, "../../../benchmarks");
const PINNED = join(BENCH, "decision-surfaces.json");
const SETS = ["malicious", "benign", "hard-negatives", "synthetic-benign"];
const tmp = mkdtempSync(join(tmpdir(), "clawvet-surfaces-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe("decision surfaces", () => {
  it("match the pinned decisions exactly", async () => {
    const current: Record<string, Record<string, string>> = {};
    for (const set of SETS) {
      for (const name of readdirSync(join(BENCH, set)).sort()) {
        let dir = join(BENCH, set, name);
        if (!existsSync(join(dir, "SKILL.md"))) {
          const text = Buffer.from(readFileSync(join(dir, "SKILL.md.b64"), "utf8"), "base64").toString("utf8");
          dir = join(tmp, set, name);
          mkdirSync(dir, { recursive: true });
          writeFileSync(join(dir, "SKILL.md"), text);
        }
        current[`${set}/${name}`] = Object.fromEntries(Object.entries(await surfaces(dir, name)).map(([k, v]) => [k, v.d]));
      }
    }
    if (process.env.UPDATE_DECISION_SURFACES) {
      writeFileSync(PINNED, `{\n${Object.entries(current).map(([id, d]) => `  ${JSON.stringify(id)}: ${JSON.stringify(d)}`).join(",\n")}\n}\n`);
      return;
    }
    expect(current).toEqual(JSON.parse(readFileSync(PINNED, "utf8")));
  }, 120_000);
});
