import { describe, expect, it } from "vitest";
import type { Finding } from "@clawvet/shared";
import { decide, judgeFloors } from "../../../packages/cli/src/decide.js";
import type { AssemblyIssue } from "../../../packages/cli/src/assemble.js";

const gap = (rule: AssemblyIssue["rule"]): AssemblyIssue => ({ path: "SKILL.md", rule, reason: rule });
const finding = (over: Partial<Finding>) => ({ category: "network", severity: "medium", title: "t", description: "d", ...over }) as Finding;
const clean = { findings: [], riskScore: 0, recommendation: "approve" as const };
const none = { block: [], ask: [] };

describe("decide", () => {
  it.each([
    ["clean", clean, none, undefined, "allow", "findings"],
    ["blocking gap on a clean scan", clean, { block: [gap("eval")], ask: [] }, undefined, "block", "coverage"],
    ["asking gap on a clean scan", clean, { block: [], ask: [gap("escape")] }, undefined, "warn", "coverage"],
    ["asking gap leaves a worse verdict alone", { ...clean, riskScore: 80, recommendation: "block" as const }, { block: [], ask: [gap("escape")] }, undefined, "block", "findings"],
    ["score at --block-at", { ...clean, riskScore: 30, recommendation: "warn" as const }, none, 26, "block", "findings"],
    ["score under a raised --block-at", { ...clean, riskScore: 80, recommendation: "block" as const }, none, 90, "warn", "findings"],
    ["known-bad indicator at any threshold", { ...clean, findings: [finding({ disqualifying: true })] }, none, 101, "block", "findings"],
    ["no recommendation is not a pass", { findings: [], riskScore: 0 }, none, undefined, "warn", "findings"],
  ] as const)("%s", (_, result, coverage, blockAt, action, by) => {
    expect(decide({ result: result as never, coverage: coverage as never, blockAt })).toEqual({ action, by });
  });

  it("settles without the judge only on a known-bad indicator or unreadable content", () => {
    expect(judgeFloors(clean, [gap("binary")]).settled).toBe(true);
    expect(judgeFloors({ ...clean, findings: [finding({ disqualifying: true })] }, []).settled).toBe(true);
    expect(judgeFloors({ ...clean, findings: [finding({ severity: "critical" })] }, [gap("eval")])).toEqual({ disqualified: false, findingsBlock: true, settled: false });
  });
});
