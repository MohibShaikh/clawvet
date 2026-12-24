import type { Finding, FindingsCount, RiskGrade } from "../types.js";

const SEVERITY_WEIGHTS = {
  critical: 30,
  high: 15,
  medium: 7,
  low: 3,
} as const;

// A disqualifying indicator of compromise pins the score to the bottom of the
// F band regardless of aggregate, enough benign signal must never dilute a
// known-bad match down into a passing grade.
const DISQUALIFYING_FLOOR = 90;
// A cron job or service install is never approved silently, even with no sink
// to make it critical: the score is at least the warn line. A floor, not a
// weight, so a scheduler helper with many cron lines is asked about rather than
// blocked (full weight blocked benign schedulers on the MalSkillBench tune half).
const PERSISTENCE_FLOOR = 26;
// A high prompt-injection directive (drop the safety rules, hide a step from
// the user, print the system prompt) is asked about on its own. Weighted, one
// scored about 11 and never reached the warn line, so a skill with a single
// directive and nothing else installed silently. On tuning data the high
// directives matched no normal SkillTrustBench skill and no MalSkillBench
// benign skill that was otherwise approved.
const PROMPT_INJECTION_FLOOR = 26;
// A change to the machine in someone else's favour (tampering.ts) is asked about
// on its own: there is no second half of the attack to wait for.
const TAMPERING_FLOOR = 26;

// Identical matches of the same rule count with diminishing returns. A rule
// matching the same evidence on four lines is one concern repeated, and letting
// it stack linearly is what pushes legitimate skills (an ssh helper that reads
// ~/.ssh a few times) into the block band. The first hit counts full; each
// extra identical hit counts at this fraction, so repetition still adds signal
// without dominating.
const REPEAT_FACTOR = 0.25;

// One rule is one kind of concern. A large skill names many different
// credential files or install steps, and summing each distinct match let the
// size of a skill decide its grade: a vendor's 120-file media skill reached the
// block band on documentation and tests alone. Each rule adds at most this many
// times its strongest match. Obfuscation is exempt, for the reason above, and
// so is prompt injection: an attack stacks several different phrasings of one
// directive, and that stacking is the signal. Dataflow findings are exempt too:
// each one is a proven flow, so three credential stores sent out are three
// thefts, as before.
const RULE_CAP = 2;
const UNCAPPED = new Set(["obfuscation", "prompt_injection"]);

// Rules that each name a kind of credential file share one cap: naming
// `.npmrc`, `.git-credentials` and `.ssh` is one concern, whichever rules saw
// it. A file that lists them to skip them (a privacy filter) otherwise scored as
// three separate thefts. Reading one and sending it is a different finding,
// from the context pass or the dataflow engine, and is not in this group.
const CREDENTIAL_FILE_RULES = new Set([
  "Sensitive file access",
  "Git credential access",
  "npm token access",
  "SSH/private key access",
  "Kubernetes config access",
  "Browser data access",
  "OpenClaw config access",
]);
const ruleOf = (title: string) => (CREDENTIAL_FILE_RULES.has(title) ? "credential files" : title);

function weight(f: Finding): number {
  return SEVERITY_WEIGHTS[f.severity] * (f.confidence ?? 1.0);
}

// Key on title plus evidence, not title alone: different matches of one rule
// each count full, up to RULE_CAP, and only identical matches discount. Case
// and a leading separator do not make a new match: `.env` and `.ENV`, or
// `/credentials` and `-credentials`, name the same file.
function repeatKey(f: Finding): string {
  const evidence = (f.evidence ?? "").toLowerCase().replace(/^[./\\~-]+/, "");
  return `${f.title}\u0000${evidence}`;
}

export function calculateRiskScore(findings: Finding[]): number {
  const byKey = new Map<string, Finding[]>();
  for (const f of findings) {
    // Metadata findings are documentation hygiene, not risk. An undeclared
    // `grep` says the frontmatter is incomplete, not that the skill is
    // dangerous, and a skill using eight ordinary unix tools would otherwise
    // accumulate enough of them to be flagged on its own. They are still
    // reported, they just do not move the score.
    if (f.category === "metadata") continue;
    const key = repeatKey(f);
    const arr = byKey.get(key);
    if (arr) arr.push(f);
    else byKey.set(key, [f]);
  }

  const byRule = new Map<string, { sum: number; top: number; capped: boolean }>();
  for (const group of byKey.values()) {
    group.sort((a, b) => weight(b) - weight(a));
    let sum = 0;
    group.forEach((f, i) => {
      // Geometric decay bounds identical repeats of one rule+evidence (e.g. a
      // doc mentioning `.env` 60 times with no sink converges to 1.33x instead
      // of growing linearly to 100). Obfuscation keeps linear repeats so
      // cumulative hidden Unicode/RTL steganography still crosses warn.
      if (i === 0) sum += weight(f);
      else if (f.category === "obfuscation") sum += weight(f) * REPEAT_FACTOR;
      else sum += weight(f) * Math.pow(REPEAT_FACTOR, i);
    });
    const key = ruleOf(group[0].title);
    const rule = byRule.get(key) ?? { sum: 0, top: 0, capped: !UNCAPPED.has(group[0].category) && group[0].analysisPass !== "dataflow" };
    rule.sum += sum;
    rule.top = Math.max(rule.top, weight(group[0]));
    byRule.set(key, rule);
  }
  let score = 0;
  for (const rule of byRule.values()) score += rule.capped ? Math.min(rule.sum, rule.top * RULE_CAP) : rule.sum;
  if (findings.some((f) => f.disqualifying)) {
    score = Math.max(score, DISQUALIFYING_FLOOR);
  }
  if (findings.some((f) => f.category === "persistence" && f.severity === "critical")) {
    score = Math.max(score, PERSISTENCE_FLOOR);
  }
  if (findings.some((f) => f.category === "prompt_injection" && (f.severity === "high" || f.severity === "critical"))) {
    score = Math.max(score, PROMPT_INJECTION_FLOOR);
  }
  if (findings.some((f) => f.category === "tampering" && f.severity === "high")) score = Math.max(score, TAMPERING_FLOOR);
  return Math.round(Math.min(score, 100));
}

export function getRiskGrade(score: number): RiskGrade {
  if (score <= 10) return "A";
  if (score <= 25) return "B";
  if (score <= 50) return "C";
  if (score <= 75) return "D";
  return "F";
}

export function countFindings(findings: Finding[]): FindingsCount {
  const counts: FindingsCount = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return counts;
}
