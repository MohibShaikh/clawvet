import type { ScanResult } from "@clawvet/shared";
import type { AssemblyResult } from "./assemble.js";
import { BLOCK_AT } from "./decide.js";
import type { RuleId } from "./policy.js";

// What a report says, as opposed to what the install gate does (decide.ts). A
// gate has to stop at "could not tell". A report can say so and let the reader
// carry on, so only signs of an attack fail a build here.

/** attack: signs of one. review: something to read first. clear: nothing found, which is not proof of anything. */
export type OutcomeLevel = "attack" | "review" | "clear";
export interface Outcome { level: OutcomeLevel; reasons: string[] }

// Code that is fetched and run, hidden, or built while running. The other gaps
// say ClawVet could not follow something, and good skills have plenty of those.
const ATTACK_SHAPES: Partial<Record<RuleId, string>> = {
  "pipe-to-shell": "pipes a download into a shell",
  "download-and-run": "downloads code and runs it",
  "download-executed": "runs a file it downloads",
  "download-followed": "follows instructions it downloads",
  "encoded": "runs encoded code",
  "remote-target": "runs code from another site",
  "remote-module": "loads code from another site",
  "remote-import": "loads code from another site",
  "symlink-escape": "links to files outside itself",
  "untrusted-package-source": "installs packages from a bare IP address",
  "eval": "runs code it builds while running",
};
const REASONS = 6;

export function scanOutcome(result: ScanResult & { coverage?: AssemblyResult["coverage"]; semantic?: { verdict?: string; why?: string } }): Outcome {
  const gaps = [...(result.coverage?.issues ?? []), ...(result.coverage?.warnings ?? [])];
  const at = (path: string, line?: number) => ` (${path}${line ? `:${line}` : ""})`;
  const attack = new Set<string>();
  for (const f of result.findings) if (f.disqualifying) attack.add(`known-bad: ${f.title}`);
  for (const f of result.findings) if (f.severity === "critical" && !f.disqualifying) attack.add(f.title);
  const shapes = new Set<string>();
  for (const gap of gaps) {
    const shape = ATTACK_SHAPES[gap.rule];
    if (shape && !shapes.has(shape)) { shapes.add(shape); attack.add(shape + at(gap.source ?? gap.path, gap.line)); }
  }
  if (result.semantic?.verdict === "malicious") attack.add("the AI judge found hostile behaviour");
  if (result.riskScore >= BLOCK_AT && !attack.size) attack.add(`risk score ${Math.round(result.riskScore)}`);
  if (attack.size) return { level: "attack", reasons: [...attack].slice(0, REASONS) };

  const review = new Set<string>();
  for (const f of result.findings) if (f.severity === "high") review.add(f.title);
  if (result.semantic?.verdict === "suspicious") review.add(result.semantic.why ?? "the AI judge was not satisfied");
  if (result.status === "failed" || result.recommendation !== "approve") {
    for (const gap of gaps) review.add(`not fully checked: ${gap.path}`);
    if (!review.size) review.add(`risk score ${Math.round(result.riskScore)}`);
  }
  return review.size ? { level: "review", reasons: [...review].slice(0, REASONS) } : { level: "clear", reasons: [] };
}
