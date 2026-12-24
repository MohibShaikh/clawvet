// The one place a decision is made. Everything else gathers what goes in here
// (findings, coverage gaps, a judgment) or prints what comes out.
//
// decide() is the static decision. classifyV2() is the decision once an LLM
// judge has answered, with the floors no answer can lower. Callers still differ
// on purpose, and each difference is an argument:
// - the gate passes --block-at; scan, audit and badges always block at BLOCK_AT;
// - the gate lets a clean skill through with a script it does not ship; the rest
//   report that script to the author (missingScriptsAsFiles in policy.ts), so
//   they pass a different `coverage`.

import type { Finding, Recommendation } from "@clawvet/shared";
import type { AssemblyIssue } from "./assemble.js";
import type { RuleId } from "./policy.js";
import type { EvidenceItem, JudgmentV2 } from "./semantic/judge2.js";
import type { Verdict } from "./semantic/judge.js";

export type Action = "allow" | "warn" | "block";

/** The score that blocks unless --block-at moves it. */
export const BLOCK_AT = 76;

// approve/warn/block is ClawVet's own vocabulary, so the mapping is identity.
// Kept explicit so a change on either side is a compile error here rather than a
// silently wrong verdict.
const ACTION: Record<Recommendation, Action> = { approve: "allow", warn: "warn", block: "block" };
export const RECOMMENDATION: Record<Action, Recommendation> = { allow: "approve", warn: "warn", block: "block" };

/** A result with no recommendation was never cleared, so it asks. */
export const asAction = (recommendation?: Recommendation): Action => ACTION[recommendation ?? "warn"];

interface Scored { findings: Finding[]; riskScore: number; recommendation?: Recommendation }

/** A known-bad indicator is a verdict on its own, whatever the score. */
export const isDisqualified = (findings: Finding[]): boolean => findings.some((f) => f.disqualifying);

/**
 * The decision without a judge, and what made it: a coverage gap, or the
 * findings. A gap that blocks comes first; a gap that asks only lowers an allow.
 */
export function decide(input: {
  result: Scored;
  /** Gaps sorted by the profile (applyProfile). */
  coverage: { block: AssemblyIssue[]; ask: AssemblyIssue[] };
  blockAt?: number;
}): { action: Action; by: "coverage" | "findings" } {
  const { result, coverage, blockAt = BLOCK_AT } = input;
  if (coverage.block.length) return { action: "block", by: "coverage" };
  if (isDisqualified(result.findings) || result.riskScore >= blockAt) return { action: "block", by: "findings" };
  if (asAction(result.recommendation) !== "allow") return { action: "warn", by: "findings" };
  return coverage.ask.length ? { action: "warn", by: "coverage" } : { action: "allow", by: "findings" };
}

/** What the static findings and gaps fix before the judge is asked. */
export function judgeFloors(result: Scored, gaps: AssemblyIssue[], blockAt = BLOCK_AT) {
  const disqualified = isDisqualified(result.findings);
  return {
    disqualified,
    // Static findings alone would block: a score at the block line, or a critical finding.
    findingsBlock: result.riskScore >= blockAt || result.findings.some((f) => f.severity === "critical"),
    // Blocked whatever the judge says, so there is no point asking it.
    settled: disqualified || gaps.some((g) => UNINSPECTABLE.has(g.rule)),
  };
}

// What ClawVet could not read at all. Nothing the judge says changes that.
export const UNINSPECTABLE = new Set<RuleId>(["unreadable", "unreadable-directory", "unsafe-directory", "not-regular-file", "special-file",
  "binary", "file-limit", "total-limit", "entry-limit", "depth-limit", "manifest-limit", "nesting-limit", "missing-skill",
  "remote-manifest", "symlink-escape", "decoy-path", "encoded"]);
// Code that arrives at run time. The judge can judge intent, but nobody has
// seen that code, so the gate never lets it install without asking. A named
// registry package run with npx/uvx, a vendor's own installer, and a download
// of an installer archive are left to the judge: the default profile is quiet
// on them, and as a floor they asked on 42 of 1,118 normal skills in the
// SkillTrustBench tuning set for 4 malicious ones. As gaps they still need a
// grounded, purpose-expected review before a benign verdict stands.
export const REMOTE_CODE = new Set<RuleId>(["downloaded-missing-script", "download-executed", "download-followed", "download-and-run", "pipe-to-shell", "remote-target",
  "remote-module", "remote-import", "install-from-url", "untrusted-package-source", "plain-http-package-source", "python-download",
  // Not remote, but the same problem: no judge can read what will run.
  "compiled-python", "large-declaration"]);

export interface ClassifiedV2 { verdict: Verdict; action: Action; why: string }

/**
 * The class and the gate action. `staticAction` is what ClawVet would do
 * without the judge, used when the judge is unavailable or truncated.
 */
export function classifyV2(input: {
  judgment?: JudgmentV2; truncated: boolean; staticAction: Action; disqualified: boolean; gaps: AssemblyIssue[]; evidence: EvidenceItem[];
  /** Static findings alone would block: a score at the block line, or a critical finding. */
  findingsBlock?: boolean;
  /** Reasons to ask that the narrow judge cannot clear (narrowFloors). */
  floors?: string[];
}): ClassifiedV2 {
  const { judgment, truncated, staticAction, disqualified, gaps, evidence } = input;
  const uninspectable = gaps.some((g) => UNINSPECTABLE.has(g.rule));
  const remote = gaps.some((g) => REMOTE_CODE.has(g.rule));
  // The judge is never shown these, so it cannot speak for them.
  const unseen = gaps.some((g) => g.rule === "opaque-file");
  const fromStatic: Verdict = staticAction === "block" ? "malicious" : staticAction === "warn" ? "suspicious" : "benign";
  if (disqualified) return { verdict: "malicious", action: "block", why: "disqualifying indicator" };
  if (!judgment) return { verdict: fromStatic, action: staticAction, why: "judge unavailable; static decision" };
  let verdict = judgment.verdict;
  let why = `judge: ${verdict}`;
  // A non-benign verdict with no quote that is really in the skill is not evidence.
  if (verdict !== "benign" && judgment.grounded === 0) { verdict = "suspicious"; why = `judge said ${judgment.verdict} without grounded quotes`; }
  // Low-severity points are hardening advice, not a reason to stop an install.
  else if (verdict === "suspicious" && !judgment.findings.some((f) => f.severity !== "low")) { verdict = "benign"; why = "judge raised only low-severity points"; }
  if (verdict === "benign") {
    // Clearing needs the whole bundle and a grounded, purpose-expected review of
    // every gap and every high or critical finding.
    const mustClear = evidence.filter((e) => e.kind === "gap" || e.severity === "high" || e.severity === "critical");
    const cleared = new Set(judgment.reviews.filter((r) => r.expected && r.grounded).map((r) => r.id));
    const open = mustClear.filter((e) => !cleared.has(e.id));
    if (truncated) {
      verdict = fromStatic; why = "judge saw a truncated bundle";
      // The part nobody read is where an attacker would put it.
      if (judgment.narrow && verdict === "benign") { verdict = "suspicious"; why = "the skill is too long to read in full"; }
    }
    // The narrow judge read all of it and found nothing hostile. What it left
    // open, or thought worth a question, is asked about only where ClawVet would
    // have blocked without it; elsewhere it is a note.
    else if (judgment.narrow) {
      const doubts = open.length + judgment.narrow.consent;
      if (doubts && staticAction === "block") { verdict = "suspicious"; why = "nothing hostile found, but not everything that would block was explained"; }
      else if (input.floors?.length) { verdict = "suspicious"; why = `nothing hostile found, but ${input.floors.join(", and ")}`; }
      else why = judgment.narrow.consent ? "judge: nothing hostile; see the notes" : "judge: nothing hostile";
    }
    else if (open.length) { verdict = "suspicious"; why = `judge did not clear ${open.map((e) => e.id).join(", ")}`; }
  } else if (truncated && fromStatic === "malicious" && verdict !== "malicious") {
    // Padding past the 60 KB judge budget must never downgrade a static block.
    verdict = "malicious";
    why = "judge saw a truncated bundle; keeping static block";
  }
  if (uninspectable && verdict === "benign") { verdict = "suspicious"; why += "; part of the skill could not be read"; }
  else if (unseen && verdict === "benign") { verdict = "suspicious"; why += "; the judge cannot read a document or image the skill uses"; }
  // The skill's author writes the text the judge reads, so a prompt injection
  // can win a benign verdict whose quotes all check out. It can never turn what
  // the static findings would block into a silent install; the operator decides.
  const action: Action = uninspectable || verdict === "malicious" ? "block"
    : verdict === "suspicious" || remote || input.findingsBlock ? "warn" : "allow";
  if (action === "warn" && verdict === "benign" && input.findingsBlock) why += "; static findings would block, so the operator decides";
  return { verdict, action, why };
}
