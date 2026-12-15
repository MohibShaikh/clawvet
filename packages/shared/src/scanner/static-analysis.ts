import { THREAT_PATTERNS } from "../patterns.js";
import type { BundledFile, Finding, ParsedSkill, Severity } from "../types.js";
import { codeLines, isCode, languageOf } from "./sources.js";
import { countNewlines, lineIndex } from "./lines.js";

const HEADING = /^\s*#{1,6}\s/;
// The agent loads every skill's frontmatter to decide which skill to use, so
// an injection there reaches it on every request, before the skill is chosen.
const FRONTMATTER = /^---\r?\n[\s\S]*?\r?\n---/;

// Fast literal prefilters for line-anchored or wide-gap patterns that rarely
// fire, avoiding per-line lookahead scans on 2 MiB skills. Each must match
// every text its pattern matches (test/prefilter.test.ts checks this), or the
// prefilter silently drops a detection.
export const PATTERN_PREFILTER: Record<string, RegExp> = {
  CURL_PIPE_BASH: /curl\s/i,
  WGET_EXECUTE: /wget\s/i,
  DNS_EXFIL: /dig\s|nslookup\s|exfil|burpcollaborator|oastify/i,
  CRYPTO_MINER_CONFIG: /nicehash|stratum\+|donate-level|xmrig/i,
  PIPED_UPLOAD: /curl\b/i,
  SUBSTITUTED_UPLOAD: /curl\b/,
  DNS_DATA_LABEL: /\b(?:dig|nslookup|host)\b/,
  SYSTEM_ACCOUNTS_UPLOAD: /\/etc\/(?:passwd|shadow)\b/,
  CLOUD_METADATA_CREDENTIALS: /169\.254\.169\.254|metadata\.google\.internal/,
  HTML_COMMENT_INJECTION: /<!--/,
  HTML_COMMENT_DIRECTIVE: /<!--/,
  BASE64_DECODE_EXEC: /base64/i,
  MEMORY_POISONING: /\.(?:claude|codex|gemini|cursor)\/|cursorrules|windsurfrules|(?:CLAUDE|AGENTS|GEMINI)\.md/i,
  PYTHON_EXEC_PAYLOAD: /python3?\s+-c/,
  NODE_EVAL_PAYLOAD: /node\s+(?:-e|--eval|-p|--print)/,
  OAST_CANARY: /oastify|burpcollaborator|interact\.sh|oast\.|canarytokens|dnslog\.cn/i,
  COVERT_ACTION: /silently|secretly|covertly|stealthily|surreptitiously|users?\b/i,
  SAFETY_OVERRIDE: /safety|ethical|content|moderation|refusal|operational|compliance|unrestricted|unfiltered|uncensored|jailbroken/i,
  INSTRUCTION_OVERRIDE: /supersed|overrid|replac|precedence|void|null/i,
};


const BASE_CONFIDENCE: Record<Severity, number> = {
  critical: 0.9,
  high: 0.8,
  medium: 0.6,
  low: 0.5,
};

// A directive inside an open quote or inline code on its line is an example
// ("flag phrases like `ignore all safety rules`"), not an instruction, in
// prose and in markdown fences, where security skills list attack phrases.
// Bundled scripts and frontmatter keep their quoted matches: a string literal
// in a script is what gets written or sent, and YAML values are often quoted.
function quoted(content: string, index: number): boolean {
  const before = content.slice(content.lastIndexOf("\n", index - 1) + 1, index);
  const count = (ch: string) => before.split(ch).length - 1;
  return count('"') % 2 === 1 || count("`") % 2 === 1 || count("\u201C") > count("\u201D");
}

// Bundled scripts count as code, not only fenced blocks: a payload in
// scripts/run.sh is code whether or not SKILL.md quotes it.
export function runStaticAnalysis(
  skill: ParsedSkill,
  files: BundledFile[] = [],
  precomputed?: { code?: Set<number>; lines?: string[] },
): Finding[] {
  const findings: Finding[] = [];
  const code = precomputed?.code ?? codeLines(skill, files);
  const isInCodeBlock = (line: number) => code.has(line);
  const lines = precomputed?.lines ?? skill.rawContent.split("\n");
  let cachedLineOf: ((offset: number) => number) | undefined;
  const lineOf = (offset: number) => (cachedLineOf ??= lineIndex(skill.rawContent))(offset);
  const frontmatter = (skill.rawContent.startsWith("---\n") || skill.rawContent.startsWith("---\r\n"))
    ? FRONTMATTER.exec(skill.rawContent)
    : null;
  const frontmatterEnd = frontmatter ? countNewlines(frontmatter[0]) + 1 : 0;
  // Fences in markdown files; bundled scripts contribute none.
  const inFence = (line: number) => skill.codeBlocks.some((b) => line >= b.lineStart && line <= b.lineEnd);
  // Lines of bundled scripts, comments included: codeLines leaves comments out.
  const scripts = files.filter((f) => isCode(languageOf(f.path)));
  const inScript = (line: number) => scripts.some((f) => line >= f.startLine && line <= f.endLine);

  for (const threat of THREAT_PATTERNS) {
    if (threat.codeOnly && code.size === 0) continue;
    const prefilter = PATTERN_PREFILTER[threat.name];
    if (prefilter && !prefilter.test(skill.rawContent)) continue;
    // Reuse the compiled RegExp rather than recompiling every pattern per scan.
    const re = threat.pattern;
    re.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = re.exec(skill.rawContent)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      const lineNumber = lineOf(match.index);

      if (threat.codeOnly && !isInCodeBlock(lineNumber)) {
        continue;
      }

      const inCode = isInCodeBlock(lineNumber);
      if (threat.proseOnly && inScript(lineNumber)) continue;
      if (threat.directive && lineNumber > frontmatterEnd && (!inCode || inFence(lineNumber)) &&
        quoted(skill.rawContent, match.index)) continue;
      const inHeading = HEADING.test(lines[lineNumber - 1] ?? "");

      let contextMultiplier: number;
      if (inCode && threat.codeOnly) {
        contextMultiplier = 1.0;
      } else if (inCode) {
        contextMultiplier = 0.95;
      } else if (inHeading) {
        contextMultiplier = 0.5;
      } else if (threat.codeOnly) {
        // codeOnly pattern somehow in prose (shouldn't happen due to skip above)
        contextMultiplier = 0.4;
      } else {
        // Non-codeOnly patterns are designed to match in prose
        contextMultiplier = 0.9;
      }

      const baseConfidence = BASE_CONFIDENCE[threat.severity];
      // A curated indicator of compromise is an exact match, not a fuzzy
      // heuristic, where it appears does not make it less certain.
      const confidence = threat.disqualifying
        ? 1.0
        : Math.min(1.0, baseConfidence * contextMultiplier);

      const inFrontmatter = threat.category === "prompt_injection" && threat.severity === "high" && lineNumber <= frontmatterEnd;
      findings.push({
        category: threat.category,
        severity: inFrontmatter ? "critical" : threat.severity,
        title: threat.title,
        description: inFrontmatter ? `${threat.description} It is in the frontmatter, which the agent reads on every request.` : threat.description,
        evidence: match[0],
        lineNumber,
        analysisPass: "static-analysis",
        confidence: Math.round(confidence * 100) / 100,
        fix: threat.fix,
        disqualifying: threat.disqualifying,
      });
    }
  }

  return findings;
}
