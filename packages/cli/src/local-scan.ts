import { basename, dirname } from "node:path";
import { prepareShellFacts, scanSkill } from "@clawvet/shared";
import type { ScanResult } from "@clawvet/shared";
import { assembleSkill, assembleWithFacts, coverageReason, coverageWarning, type AssemblyResult } from "./assemble.js";
import { decide } from "./decide.js";
import { applyProfile, missingScriptsAsFiles, withDataflowGap, type Profile } from "./policy.js";

export type LocalScanResult = ScanResult & { coverage: AssemblyResult["coverage"] };

export function applyCoverage(result: ScanResult, assembly: AssemblyResult, profile: Profile = "default"): LocalScanResult {
  // Code the dataflow pass never reached is a coverage gap on every path
  // (audit, badge, watch, review), not only scan and gate.
  // A missing script is the author's to fix, so here it is reported as before;
  // only the install gate lets an otherwise clean skill through with one.
  assembly = missingScriptsAsFiles(withDataflowGap(result.findings, assembly));
  const { block, ask } = applyProfile(assembly.coverage, profile);
  const { action, by } = decide({ result, coverage: { block, ask } });
  if (action === "block" && by === "coverage") {
    // Coverage failure is not a malware score. Preserve the partial findings but
    // explicitly fail the scan and override its recommendation outside scoring,
    // ignore policies, and cache storage.
    return { ...result, status: "failed", recommendation: "block", summary: coverageReason(block), coverage: assembly.coverage };
  }
  // Some gaps the default profile only asks about (a missing script, a path
  // outside the skill) still leave code uninspected. The install gate asks the
  // operator; a scan has no one to ask, so CI, audit and badges still treat the
  // inspection as failed. A baseline accepts a known gap.
  const status = ask.some((gap) => assembly.coverage.issues.includes(gap)) ? "failed" : result.status;
  // A reviewable gap lowers a clean verdict to warn and leaves a worse one alone.
  if (action === "warn" && by === "coverage") {
    return { ...result, status, recommendation: "warn", summary: coverageWarning(ask), coverage: assembly.coverage };
  }
  return { ...result, status, coverage: assembly.coverage };
}

export async function scanLocalSkill(
  skillFile: string,
  options: Parameters<typeof scanSkill>[1] = {},
  profile: Profile = "default",
): Promise<LocalScanResult> {
  await prepareShellFacts();
  const assembly = await assembleWithFacts(() => assembleSkill(dirname(skillFile), undefined, basename(skillFile)));
  const result = await scanSkill(assembly.content, { ...options, files: assembly.coverage.files });
  return applyCoverage(result, assembly, profile);
}

export type FailOn = "critical" | "high" | "medium" | "low";
const SEVERITY_ORDER = ["low", "medium", "high", "critical"];

/** Whether any finding is at or above the --fail-on severity. */
export function failsAt(result: ScanResult, failOn: FailOn): boolean {
  const threshold = SEVERITY_ORDER.indexOf(failOn);
  return result.findings.some((f) => SEVERITY_ORDER.indexOf(f.severity) >= threshold);
}
