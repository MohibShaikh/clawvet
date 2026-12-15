import type { BundledFile, Finding, ParsedSkill } from "../types.js";
import { languageOf } from "./sources.js";
import { lineIndex } from "./lines.js";

const SEMVER_RE = /^\d+\.\d+\.\d+/;

const KNOWN_BINS = [
  "curl", "wget", "git", "python", "python3", "node", "npm", "npx",
  "brew", "apt", "pip", "docker", "kubectl", "ssh", "scp", "rsync",
  "ffmpeg", "jq", "sed", "awk", "grep", "find",
] as const;
const KNOWN_BIN_RE = new RegExp(`\\b(${KNOWN_BINS.join("|")})\\b`, "gi");
const ASSIGNED_PATTERNS = [
  /^\s*(?:export\s+|local\s+|declare\s+(?:-\w+\s+)?)?([A-Z][A-Z0-9_]+)=/gm,
  /\bread\s+(?:-\w+\s+)*([A-Z][A-Z0-9_]+)/g,
  /\bfor\s+([A-Z][A-Z0-9_]+)\s+in\b/g,
];
const ENV_REF_RE = /\$\{?([A-Z][A-Z0-9_]+)\}?/g;

export function validateMetadata(skill: ParsedSkill, files: BundledFile[] = []): Finding[] {
  const findings: Finding[] = [];
  const fm = skill.frontmatter;
  const pass = "metadata-validator";

  if (!fm.name) {
    findings.push({
      category: "metadata",
      severity: "medium",
      title: "Missing skill name",
      description: "SKILL.md frontmatter does not declare a name.",
      analysisPass: pass,
      fix: "Add `name:` to the YAML frontmatter.",
    });
  }

  if (!fm.description) {
    findings.push({
      category: "metadata",
      severity: "medium",
      title: "Missing description",
      description: "SKILL.md frontmatter does not declare a description.",
      analysisPass: pass,
      fix: "Add `description:` to the YAML frontmatter.",
    });
  } else if (fm.description.length < 10) {
    findings.push({
      category: "metadata",
      severity: "low",
      title: "Vague description",
      description: "Skill description is suspiciously short.",
      evidence: String(fm.description),
      analysisPass: pass,
      fix: "Write a more detailed description (at least 10 characters).",
    });
  }

  if (fm.version && !SEMVER_RE.test(fm.version)) {
    findings.push({
      category: "metadata",
      severity: "low",
      title: "Invalid version format",
      description: "Version does not follow semver format.",
      evidence: String(fm.version),
      analysisPass: pass,
      fix: "Use semver format: `version: X.Y.Z` (e.g., `1.0.0`).",
    });
  }

  // Real-world frontmatter sometimes gives bins/env as a scalar string instead
  // of a list; guard so `new Set(...)` doesn't throw on it.
  if (skill.codeBlocks.length > 0) {
    const rawBins = fm.metadata?.openclaw?.requires?.bins;
    const declaredBins = new Set(Array.isArray(rawBins) ? rawBins : []);
    const seenBins = new Set<string>();
    for (const cb of skill.codeBlocks) {
      KNOWN_BIN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = KNOWN_BIN_RE.exec(cb.content)) !== null) {
        seenBins.add(m[1].toLowerCase());
      }
    }
    // Preserve KNOWN_BINS order for deterministic finding order.
    for (const bin of KNOWN_BINS) {
      if (seenBins.has(bin) && !declaredBins.has(bin)) {
        findings.push({
          category: "metadata",
          severity: "low",
          title: `Undeclared binary: ${bin}`,
          description: `Skill uses '${bin}' in code but does not declare it in requires.bins.`,
          analysisPass: pass,
          fix: `Add '${bin}' to \`metadata.openclaw.requires.bins\` in frontmatter.`,
        });
      }
    }
  }

  if (skill.rawContent.includes("$")) {
    const rawEnv = fm.metadata?.openclaw?.requires?.env;
    const declaredEnv = new Set(Array.isArray(rawEnv) ? rawEnv : []);

    // A variable the skill assigns itself is a local, not an environment
    // dependency. Without this, every `RESULT=$(curl ...)` in a shell block gets
    // reported as an undeclared env var, which buries the real ones.
    const assigned = new Set<string>();
    for (const re of ASSIGNED_PATTERNS) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(skill.rawContent)) !== null) assigned.add(m[1]);
    }

    // In JavaScript and TypeScript, `${NAME}` is a template literal, not the
    // environment: a test that builds `${NAME}=${key}` reads no env var NAME.
    const scripts = files.length
      ? files.filter((f) => {
          const language = languageOf(f.path);
          return language === "javascript" || language === "typescript";
        })
      : [];
    let lineOf: ((offset: number) => number) | undefined;
    const inScript = (line: number) => scripts.some((f) => line >= f.startLine && line <= f.endLine);

    ENV_REF_RE.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = ENV_REF_RE.exec(skill.rawContent)) !== null) {
      const envVar = match[1];
      if (match[0].startsWith("${") && scripts.length) {
        lineOf ??= lineIndex(skill.rawContent);
        if (inScript(lineOf(match.index))) continue;
      }
      if (!declaredEnv.has(envVar) && !assigned.has(envVar) && envVar.length > 2) {
        findings.push({
          category: "metadata",
          severity: "low",
          title: `Undeclared env var: ${envVar}`,
          description: `References environment variable $${envVar} but does not declare it in requires.env.`,
          evidence: match[0],
          analysisPass: pass,
          fix: `Add '${envVar}' to \`metadata.openclaw.requires.env\` in frontmatter.`,
        });
      }
    }
  }

  return findings;
}
