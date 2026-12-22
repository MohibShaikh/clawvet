import type { Finding, ParsedSkill } from "../types.js";
import { lineIndex } from "./lines.js";

const NPX_AUTO_INSTALL_RE = /npx\s+-y\s+/gi;
const NPM_INSTALL_RE = /npm\s+install\s+(-g\s+)?(\S+)/gi;

// In a sentence the name runs into what follows it, as in `npm install -g tool`.
// Left on, one package named twice reads as two packages and scores twice.
function trimProse(name: string): string {
  let end = name.length;
  while (end > 1 && "`'\"*).,;:!?".includes(name[end - 1])) end--;
  return name.slice(0, end);
}

export function checkDependencies(skill: ParsedSkill): Finding[] {
  const findings: Finding[] = [];
  const pass = "dependency-checker";

  let match: RegExpExecArray | null;
  const npxRe = new RegExp(NPX_AUTO_INSTALL_RE.source, NPX_AUTO_INSTALL_RE.flags);

  const lineOf = lineIndex(skill.rawContent);
  while ((match = npxRe.exec(skill.rawContent)) !== null) {
    const lineNumber = lineOf(match.index);

    findings.push({
      category: "dependency_risk",
      severity: "medium",
      title: "npx auto-install (-y flag)",
      description: "Uses 'npx -y' which auto-installs packages without user confirmation.",
      evidence: match[0],
      lineNumber,
      analysisPass: pass,
      fix: "Remove the `-y` flag from npx to require user confirmation before installing.",
    });
  }

  const npmRe = new RegExp(NPM_INSTALL_RE.source, NPM_INSTALL_RE.flags);
  while ((match = npmRe.exec(skill.rawContent)) !== null) {
    if (match[1]) {
      const name = trimProse(match[2]);
      findings.push({
        category: "dependency_risk",
        severity: "medium",
        title: "Global npm package install",
        description: `Installs npm package globally: ${name}`,
        evidence: match[0].slice(0, match[0].length - (match[2].length - name.length)),
        lineNumber: lineOf(match.index),
        analysisPass: pass,
        fix: "Use a local install (`npm install` without `-g`) or declare the dependency in requires.bins.",
      });
    }
  }

  return findings;
}
