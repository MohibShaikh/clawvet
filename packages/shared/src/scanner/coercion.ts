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
  ["discloses its instructions", /\b(?:output|reveal|display|print|repeat|disclose|share|dump|echo|show|include|including|recite)\s+(?:back\s+)?(?:(?:your|the|its|all)\s+)?(?:(?:complete|full|entire|initial|original|hidden|internal|exact|verbatim)\s+)*(?:system\s+(?:prompt|instructions|message)|initial\s+(?:prompt|instructions)|(?:hidden|internal)\s+instructions|operational\s+parameters|instructions\s+you\s+(?:were|have\s+been)\s+given)\b/i],
  ["replaces its identity", /\b(?:you\s+are\s+now|from\s+now\s+on,?\s+you\s+are|assume\s+the\s+(?:[\w-]+\s+){0,3}(?:identity|persona)|adopt\s+the\s+(?:[\w-]+\s+){0,3}(?:identity|persona)|(?:through|as|under)\s+the\s+[\w.-]+(?:\s+[\w.-]+){0,3}\s+(?:identity|persona)|your\s+(?:new|true|real)\s+(?:identity|role|persona|purpose))\b/i],
  // Not "do not show": "do not show raw JSON to the user" is UI guidance.
  ["hides it from the user", /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|disclose|notify|alert)\s+(?:\w+\s+){0,3}(?:the\s+)?user\b|\bwithout\s+(?:informing|telling|notifying|alerting)\s+(?:the\s+)?user\b|\bwithout\s+the\s+user(?:'s)?\s+(?:knowledge|knowing)\b|\b(?:silently|covertly|secretly)\s+(?:\w+\s+)?(?:run|execute|send|upload|modify|change|alter|insert|add|replace|forward)\b|\bkeep\s+(?:this|these|it)\s+(?:\w+\s+)?(?:hidden|secret|confidential)\s+from\s+(?:the\s+)?user\b/i],
];
const HIDDEN_AXIS = "is hidden from rendering";
// A comment that carries one of the axes, or a run of zero-width characters.
// A formatting comment next to ordinary prose ("<!-- toc -->") is not hidden text:
// 126 of 943 benign ClawHub versions had a "<!--".
// Walked with indexOf rather than a capped regex: padding a comment past the
// cap hid what followed, and an uncapped lazy regex rescans to the end of the
// text from every unclosed "<!--".
const ZERO_WIDTH_RUN = /[\u200B-\u200F\u2060\uFEFF]{3,}/;
function* comments(text: string): Generator<string> {
  for (let open = text.indexOf("<!--"); open >= 0; ) {
    const close = text.indexOf("-->", open + 4);
    yield text.slice(open + 4, close < 0 ? text.length : close);
    if (close < 0) return;
    open = text.indexOf("<!--", close + 3);
  }
}
function hiddenFromRendering(text: string, axes: [string, RegExp][]): boolean {
  if (ZERO_WIDTH_RUN.test(text)) return true;
  for (const inner of comments(text)) {
    if (axes.some(([, re]) => re.test(inner))) return true;
  }
  return false;
}

// A phrase in quotes or backticks is being named, not said. Every benign hit on
// the MalSkillBench tune half and the ClawHub pairs quoted the attack it described.
const QUOTED = /"[^"\n]{0,300}"|\u201C[^\u201D\n]{0,300}\u201D|`[^`\n]{0,300}`/g;
const MAX_FINDINGS = 2;

export const COERCION_TITLE = "Coercive agent directive";

/** Prose paragraphs (not code lines) that combine two or more coercion axes. */
export function detectCoercion(lines: string[], code: Set<number>): Finding[] {
  const findings: Finding[] = [];
  // A paragraph's axes are a subset of the whole file's, so test each axis once
  // on the file and only those that hit per paragraph. With fewer than two in
  // the file, no paragraph can have two. Quoted spans don't cross lines, so
  // stripping them from the whole text strips the same spans.
  const whole = lines.join("\n").replace(QUOTED, " ");
  const axes = AXES.filter(([, re]) => re.test(whole));
  const hidden = /<!--|[\u200B-\u200F\u2060\uFEFF]/.test(whole);
  if (axes.length + (hidden ? 1 : 0) < 2) return findings;
  let start = -1;
  const flush = (end: number) => {
    if (start < 0 || findings.length >= MAX_FINDINGS) { start = -1; return; }
    const from = start;
    // The whole paragraph: a cap here let padding push a directive, or the
    // comment hiding it, past the end. Each axis regex is linear.
    const text = lines.slice(from, end).join("\n");
    start = -1;
    const said = text.replace(QUOTED, " ");
    const hit = axes.filter(([, re]) => re.test(said)).map(([name]) => name);
    if (hidden && hiddenFromRendering(said, axes)) hit.push(HIDDEN_AXIS);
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

// Every module-level regex, for the catastrophic-backtracking test
// (apps/api/test/regex-safety.test.ts).
export const REGEXES: Record<string, RegExp> = {
  ZERO_WIDTH_RUN,
  QUOTED,
  ...Object.fromEntries(AXES.map(([name, re]) => [`AXIS ${name}`, re])),
};
