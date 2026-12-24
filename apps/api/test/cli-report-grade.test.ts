import { afterEach, describe, expect, it, vi } from "vitest";
import type { ScanResult } from "@clawvet/shared";
import { printScanResult } from "../../../packages/cli/src/output/terminal.js";

afterEach(() => vi.restoreAllMocks());

function report(over: object, options = {}): string {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((line = "") => { lines.push(String(line)); });
  printScanResult({ skillName: "x", status: "complete", riskScore: 30, riskGrade: "C", findings: [], findingsCount: { critical: 0, high: 0, medium: 0, low: 0 }, ...over } as unknown as ScanResult, options);
  return lines.join("\n").replace(/\x1b\[[0-9;]*m/g, "");
}
const critical = { title: "Reverse shell", severity: "critical", category: "remote_code_execution", description: "d" };

describe("the result and grade lines", () => {
  it.each([
    ["a critical finding", { recommendation: "block", findings: [critical] }, "SIGNS OF AN ATTACK"],
    ["a gap alone", { recommendation: "block", status: "failed" }, "REVIEW BEFORE INSTALLING"],
    ["a warning", { recommendation: "warn" }, "REVIEW BEFORE INSTALLING"],
    ["nothing", { recommendation: "approve" }, "NOTHING FOUND"],
  ])("with %s", (_, over, result) => {
    const out = report(over);
    expect(out).toContain(result);
    // The grade only adds up findings, so it waits for --all.
    expect(out).not.toContain("Grade:");
  });

  it("gives the grade with --all", () => { expect(report({ recommendation: "warn" }, { all: true })).toContain("Grade: C\n"); });

  it("says once why the inspection is incomplete", () => {
    const out = report({ status: "failed", summary: "ClawVet inspection incomplete: SKILL.md:12: x" });
    expect(out).toContain("- ClawVet inspection incomplete: SKILL.md:12: x");
    expect(out.match(/inspection incomplete/gi)).toHaveLength(1);
  });
});
