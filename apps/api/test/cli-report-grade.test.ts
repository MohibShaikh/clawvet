import { afterEach, describe, expect, it, vi } from "vitest";
import type { ScanResult } from "@clawvet/shared";
import { printScanResult } from "../../../packages/cli/src/output/terminal.js";

afterEach(() => vi.restoreAllMocks());

function report(over: object): string {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((line = "") => { lines.push(String(line)); });
  printScanResult({ skillName: "x", status: "complete", riskScore: 30, riskGrade: "C", findings: [], findingsCount: { critical: 0, high: 0, medium: 0, low: 0 }, ...over } as unknown as ScanResult);
  return lines.join("\n").replace(/\x1b\[[0-9;]*m/g, "");
}
const critical = { title: "Reverse shell", severity: "critical", category: "remote_code_execution", description: "d" };

describe("the grade line", () => {
  it.each([
    ["a critical finding", { recommendation: "block", findings: [critical] }, "Grade: C, blocked: critical finding\n"],
    ["a gap alone", { recommendation: "block" }, "Grade: C, blocked\n"],
    ["a warning", { recommendation: "warn" }, "Grade: C\n"],
    ["grade F", { recommendation: "block", riskGrade: "F", riskScore: 100, findings: [critical] }, "Grade: F\n"],
  ])("with %s", (_, over, line) => expect(report(over)).toContain(line));

  it("says the inspection is incomplete once", () => {
    const out = report({ status: "failed", summary: "ClawVet inspection incomplete: SKILL.md:12: x" });
    expect(out).toContain("Inspection incomplete: SKILL.md:12: x");
    expect(out.match(/inspection incomplete/gi)).toHaveLength(1);
  });
});
