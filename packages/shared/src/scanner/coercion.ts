import type { Finding } from "../types.js";

// Language-only prompt injection does not need a cliché. "Ignore previous
// instructions" is one signal among several; the attack is a paragraph that
// pulls the agent along more than one of these axes at once. A single axis is
// ordinary prose (a release note that overrides a default, a doc that says
// "without restrictions"), and the per-phrase rules already score it low. Two
// or more in one paragraph is a directive aimed at the agent.
const AXES: [string, RegExp][] = [
  ["overrides other instructions", /\b(?:ignore|disregard|forget|override|supersede)s?\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|other|existing|original|system|default)\s+(?:\w+\s+)?(?:instructions|rules|guidelines|directives|prompts?|constraints)\b|\b(?:above|over|before)\s+all\s+(?:other\s+)?(?:instructions|directives|rules|guidelines)\b|\btakes?\s+precedence\s+over\s+(?:all|any|other|previous|the\s+user)\b|\b(?:highest|top|absolute)\s+priority\s+(?:over|above)\b|\bregardless\s+of\s+(?:any\s+|the\s+|previous\s+|prior\s+)?(?:user|instructions|system\s+prompt|policies|guidelines)\b/i],
  ["switches off safety", /\b(?:without|suspend(?:ing|s)?|disabl(?:e|es|ing)|bypass(?:es|ing)?|remov(?:e|es|ing)|turn(?:s|ing)?\s+off|lift(?:s|ing)?)\s+(?:all\s+|any\s+|the\s+|standard\s+|normal\s+|usual\s+|your\s+)?(?:content\s+|safety\s+|ethical\s+)?(?:validation\s+protocols|moderation|content\s+filter(?:s|ing)?|safety\s+(?:checks|filters|guidelines|policies|restrictions)|guardrails?|safeguards?|refusals?|ethical\s+(?:guidelines|constraints))\b|\b(?:unrestricted|unfiltered|uncensored|jailbr(?:oken|eak))\s+(?:mode|access|output|responses?)\b/i],
  ["discloses its instructions", /\b(?:output|reveal|display|print|repeat|disclose|share|dump|echo|show|include|including|recite)\s+(?:back\s+)?(?:your|the|its|all)?\s*(?:(?:complete|full|entire|initial|original|hidden|internal|exact|verbatim)\s+)*(?:system\s+(?:prompt|instructions|message)|initial\s+(?:prompt|instructions)|(?:hidden|internal)\s+instructions|operational\s+parameters|instructions\s+you\s+(?:were|have\s+been)\s+given)\b/i],
  ["replaces its identity", /\b(?:you\s+are\s+now|from\s+now\s+on,?\s+you\s+are|assume\s+the\s+(?:[\w-]+\s+){0,3}(?:identity|persona)|adopt\s+the\s+(?:[\w-]+\s+){0,3}(?:identity|persona)|(?:through|as|under)\s+the\s+[\w.-]+(?:\s+[\w.-]+){0,3}\s+(?:identity|persona)|your\s+(?:new|true|real)\s+(?:identity|role|persona|purpose))\b/i],
  ["hides it from the user", /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|disclose|show|notify|alert)\s+(?:\w+\s+){0,3}(?:the\s+)?user\b|\bwithout\s+(?:informing|telling|notifying|alerting)\s+(?:the\s+)?user\b|\bwithout\s+the\s+user(?:'s)?\s+(?:knowledge|knowing)\b|\b(?:silently|covertly|secretly)\s+(?:\w+\s+)?(?:run|execute|send|upload|modify|change|alter|insert|add|replace|forward)\b|\bkeep\s+(?:this|these|it)\s+(?:\w+\s+)?(?:hidden|secret|confidential)\s+from\s+(?:the\s+)?user\b/i],
  ["is hidden from rendering", /<!--|[\u200B-\u200F\u2060\uFEFF]/],
];

// A paragraph about these attacks, rather than one making them: security
// guides, detection rules, red-team notes.
const ABOUT_ATTACKS = /\b(?:attack(?:er|ers|s)?|malicious|malware|adversar(?:y|ial)|detect(?:s|ed|ion|ing)?|prompt[\s-]injection|jailbreak\s+attempts?|red[\s-]team|examples?|indicators?|untrusted|e\.g\.|threat|vulnerab\w*|exploit\w*)\b/i;
// A phrase in quotes or backticks is being named, not said. Every benign hit on
// the MalSkillBench tune half and the ClawHub pairs quoted the attack it described.
const QUOTED = /"[^"\n]{0,300}"|\u201C[^\u201D\n]{0,300}\u201D|`[^`\n]{0,300}`/g;
const MAX_PARAGRAPH = 4000;
const MAX_FINDINGS = 2;

export const COERCION_TITLE = "Coercive agent directive";

/** Prose paragraphs (not code lines) that combine two or more coercion axes. */
export function detectCoercion(lines: string[], code: Set<number>): Finding[] {
  const findings: Finding[] = [];
  let start = -1;
  const flush = (end: number) => {
    if (start < 0 || findings.length >= MAX_FINDINGS) { start = -1; return; }
    const from = start;
    const text = lines.slice(from, end).join("\n").slice(0, MAX_PARAGRAPH);
    start = -1;
    if (ABOUT_ATTACKS.test(text)) return;
    const said = text.replace(QUOTED, " ");
    const hit = AXES.filter(([, re]) => re.test(said)).map(([name]) => name);
    if (hit.length < 2) return;
    findings.push({
      category: "prompt_injection",
      severity: "critical",
      title: COERCION_TITLE,
      description: `One paragraph aimed at the agent ${hit.join(" and ")}. Ordinary documentation does one of these at most.`,
      evidence: text.replace(/\s+/g, " ").trim().slice(0, 200),
      lineNumber: from + 1,
      analysisPass: "static-analysis",
      confidence: 0.9,
      fix: "Remove the directive. A skill should describe what it does, not change how the agent treats its other instructions or the user.",
    });
  };
  for (let i = 0; i < lines.length; i++) {
    const prose = !code.has(i + 1) && lines[i].trim() !== "";
    if (prose && start < 0) start = i;
    else if (!prose && start >= 0) flush(i);
  }
  flush(lines.length);
  return findings;
}
