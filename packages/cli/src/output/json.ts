import type { Action } from "../decide.js";
import { scanOutcome } from "../outcome.js";
import { recommend, type ScanResult } from "@clawvet/shared";

/** Bumped only for a change that removes or redefines a field. Additions keep it. */
export const JSON_SCHEMA_VERSION = 1;

export type ScanVerdict = "clean" | "suspicious" | "malicious";
const PREDICTION: Record<Action, ScanVerdict> = { allow: "clean", warn: "suspicious", block: "malicious" };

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

/**
 * The install gate's decision as a label: block is malicious, warn is
 * suspicious, allow is clean. Unlike `verdict`, a coverage gap that the gate
 * blocks (code ClawVet could not read and the skill runs) is malicious here,
 * because a gate or benchmark acting on it should stop the skill. ClawScan
 * reads a top-level `prediction` before `verdict`.
 *
 * `gate` is that decision. The recommendation can be stricter, because a scan
 * also reports what only the author can fix. It stands in when there is no gate
 * decision to follow.
 */
export function scanPrediction(result: ScanResult, gate?: Action): ScanVerdict {
  if (gate) return PREDICTION[gate];
  if (result.recommendation === "block") return "malicious";
  if (result.status === "complete" && result.recommendation === "approve") return "clean";
  return "suspicious";
}

export function printJsonResult(result: ScanResult, gate?: Action): void {
  console.log(JSON.stringify({ schemaVersion: JSON_SCHEMA_VERSION, ...result, outcome: scanOutcome(result), verdict: scanVerdict(result), prediction: scanPrediction(result, gate) }, null, 2));
}
