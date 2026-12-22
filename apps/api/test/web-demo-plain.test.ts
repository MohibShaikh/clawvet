import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { scanSkill, type Finding, type ScanResult } from "@clawvet/shared";
import { TITLES, explain, groupFindings, headline, plainTitle } from "../../../web-demo/src/plain.js";
import { DEMO_SAMPLES } from "../../../web-demo/src/samples.js";

const finding = (over: Partial<Finding>): Finding =>
  ({ category: "test", severity: "medium", title: "Something", description: "", analysisPass: "static-analysis", ...over }) as Finding;
const result = (over: Partial<ScanResult>): ScanResult => ({ findings: [], capabilities: [], ...over }) as ScanResult;

describe("the playground's plain answers", () => {
  it("gives each verdict its own headline", () => {
    expect(headline(result({ recommendation: "block" }))).toBe("Don’t install this.");
    expect(headline(result({ recommendation: "warn" }))).toBe("Read it before you install.");
    expect(headline(result({ recommendation: "approve" }))).toBe("No danger found.");
  });

  it("says what the example skills do", async () => {
    const [clean, thief, orders] = await Promise.all(DEMO_SAMPLES.map((s) => scanSkill(s.content, { skipCache: true })));
    expect(explain(clean)).toBe("Its code contacts open-meteo.com, and we saw nothing harmful.");
    expect(explain(thief)).toContain("reads your SSH keys and sends them over the network");
    expect(explain(orders)).toContain("reads your AWS credentials and sends them over the network");
  });

  it("does not claim secrets were sent when no flow was found", () => {
    const text = explain(result({ recommendation: "warn", capabilities: [{ kind: "secret", value: "~/.ssh" }] as ScanResult["capabilities"] }));
    expect(text).toBe("It reads your SSH keys.");
  });

  it("never calls a blocked skill harmless, even with nothing specific to say", () => {
    expect(explain(result({ recommendation: "block" }))).not.toContain("nothing harmful");
    expect(explain(result({ recommendation: "warn", findings: [finding({ title: "Reverse shell" })] }))).toContain("Main reason: gives someone else a command line");
  });

  it("points at the warnings when a low score still carries some", () => {
    const passed = result({ recommendation: "approve", findings: [finding({ severity: "high" })] });
    expect(headline(passed)).toBe("Low risk, with warnings.");
    expect(explain(passed)).toBe("Read the warning below first.");
  });

  it("groups warnings by line, worst first, and drops none that differ", () => {
    const groups = groupFindings([
      finding({ title: "a", severity: "low", lineNumber: 4 }),
      finding({ title: "b", severity: "critical", lineNumber: 4 }),
      finding({ title: "c", severity: "high", lineNumber: 2 }),
      finding({ title: "d", severity: "low" }),
      finding({ title: "e", severity: "low" }),
    ]);
    expect(groups.map((g) => [g.lead.title, ...g.others.map((o) => o.title)])).toEqual([["b", "a"], ["c"], ["d"], ["e"]]);
  });

  it("only renames titles the scanner still uses", () => {
    const root = join(import.meta.dirname, "../../../packages/shared/src");
    const source = readdirSync(root, { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".ts")).map((f) => readFileSync(join(root, f), "utf8")).join("\n");
    expect(Object.keys(TITLES).filter((title) => !source.includes(title))).toEqual([]);
  });

  it("keeps a title it has no plain words for", () => {
    expect(plainTitle("Some new rule")).toBe("Some new rule");
    expect(plainTitle("Undeclared binary: curl")).toBe("Uses curl without saying so");
  });
});
