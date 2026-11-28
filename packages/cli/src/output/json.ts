import { recommend, type ScanResult } from "@clawvet/shared";

/** Bumped only for a change that removes or redefines a field. Additions keep it. */
export const JSON_SCHEMA_VERSION = 1;

export type ScanVerdict = "clean" | "suspicious" | "malicious";

/**
 * One label for tools that read a prediction (ClawScan reads `verdict`).
 * malicious: blocked on the findings themselves (score at the block line, a
 * known-bad indicator, or a malicious semantic verdict). clean: inspection
 * complete and approved. Everything else, including a block that comes only
 * from a coverage gap, is suspicious: never clean, not proof of malice.
 */
export function scanVerdict(result: ScanResult & { semantic?: { verdict?: string } }): ScanVerdict {
  if (result.recommendation === "block" && (
    recommend(result.riskScore) === "block" ||
    result.findings.some((f) => f.disqualifying) ||
    result.semantic?.verdict === "malicious"
  )) return "malicious";
  if (result.status === "complete" && result.recommendation === "approve") return "clean";
  return "suspicious";
}

export function printJsonResult(result: ScanResult): void {
  console.log(JSON.stringify({ schemaVersion: JSON_SCHEMA_VERSION, ...result, verdict: scanVerdict(result) }, null, 2));
}
