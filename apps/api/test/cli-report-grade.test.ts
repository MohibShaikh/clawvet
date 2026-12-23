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

describe("the result and grade lines", () => {
  it.each([
    ["a critical finding", { recommendation: "block", findings: [critical] }, "SIGNS OF AN ATTACK"],
    ["a gap alone", { recommendation: "block", status: "failed" }, "REVIEW BEFORE INSTALLING"],
    ["a warning", { recommendation: "warn" }, "REVIEW BEFORE INSTALLING"],
    ["nothing", { recommendation: "approve" }, "NOTHING FOUND"],
  ])("with %s", (_, over, result) => {
    const out = report(over);
    expect(out).toContain(result);
    expect(out).toContain("Grade: C\n");
  });

  it("says the inspection is incomplete once", () => {
    const out = report({ status: "failed", summary: "ClawVet inspection incomplete: SKILL.md:12: x" });
    expect(out).toContain("Inspection incomplete: SKILL.md:12: x");
    expect(out.match(/inspection incomplete/gi)).toHaveLength(1);
  });
});
