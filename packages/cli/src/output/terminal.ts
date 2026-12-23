import chalk from "chalk";
import type { BundledFile, Capability, ScanResult, Severity } from "@clawvet/shared";
import type { AssemblyResult } from "../assemble.js";
import { scanOutcome, type OutcomeLevel } from "../outcome.js";
import { locateCapabilities, PERMISSION_LABELS } from "../capabilities.js";
export { locateCapabilities } from "../capabilities.js";

// Strip ANSI/OSC/DCS/C1 escape sequences and control characters so untrusted
// skill text cannot forge terminal lines or reach terminal features (e.g. OSC 52).
export function sanitizeTerminal(value: string): string {
  return value
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)/g, "")
    .replace(/\x1b[PX^_][^\x1b]*(?:\x1b\\|$)/g, "")
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "")
    .replace(/\x9b[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\r\n?|\n/g, " ")
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "");
}

function formatLocation(lineNumber: number, files?: BundledFile[]): string {
  const file = files?.find((f) => lineNumber >= f.startLine && lineNumber <= f.endLine);
  if (!file) return `Line: ${lineNumber}`;
  return `Location: ${sanitizeTerminal(file.path)}:${lineNumber - file.startLine + 1}`;
}


function printPermissions(capabilities: Capability[] | undefined): void {
  if (!capabilities) return;
  console.log("  Permissions (what the code can do):");
  if (!capabilities.length) {
    console.log(`    ${chalk.green("No network, secret, persistence or high-risk behaviour found in code.")}`);
    console.log();
    return;
  }
  for (const kind of Object.keys(PERMISSION_LABELS) as Capability["kind"][]) {
    const items = capabilities.filter((c) => c.kind === kind);
    if (!items.length) continue;
    const shown = items.slice(0, 6).map((c) => {
      const where = c.file ? chalk.dim(` (${sanitizeTerminal(c.file)}${c.line ? `:${c.line}` : ""})`) : "";
      const declared = c.declared ? chalk.dim(" declared") : "";
      return `${sanitizeTerminal(c.value)}${declared}${where}`;
    });
    const more = items.length > 6 ? chalk.dim(` +${items.length - 6} more`) : "";
    console.log(`    ${PERMISSION_LABELS[kind].padEnd(12)} ${shown.join(", ")}${more}`);
  }
  console.log();
}

const SEVERITY_COLORS: Record<Severity, (s: string) => string> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.blue,
};

const GRADE_COLORS: Record<string, (s: string) => string> = {
  A: chalk.green.bold,
  B: chalk.greenBright,
  C: chalk.yellow.bold,
  D: chalk.redBright.bold,
  F: chalk.bgRed.white.bold,
};

const OUTCOME_LABELS: Record<OutcomeLevel, string> = { attack: "SIGNS OF AN ATTACK", review: "REVIEW BEFORE INSTALLING", clear: "NOTHING FOUND" };
const OUTCOME_COLORS: Record<OutcomeLevel, (s: string) => string> = { attack: chalk.bgRed.white.bold, review: chalk.bgYellow.black.bold, clear: chalk.bgGreen.black.bold };

export function printScanResult(result: ScanResult & { coverage?: AssemblyResult["coverage"] }): void {
  const files = result.coverage?.files;
  console.log();
  console.log(chalk.bold("━".repeat(60)));
  console.log(chalk.bold("  ClawVet Scan Report"));
  console.log(chalk.bold("━".repeat(60)));
  console.log();

  const label = (result as { target?: string }).target === "plugin" ? "Plugin: " : "Skill:  ";
  console.log(`  ${label} ${chalk.bold(sanitizeTerminal(String(result.skillName ?? "unknown")))}`);
  if (result.skillVersion) {
    console.log(`  Version: ${sanitizeTerminal(String(result.skillVersion))}`);
  }
  console.log();

  const outcome = scanOutcome(result);
  console.log(`  Result: ${OUTCOME_COLORS[outcome.level](` ${OUTCOME_LABELS[outcome.level]} `)}`);
  for (const reason of outcome.reasons) console.log(`    - ${sanitizeTerminal(reason)}`);
  if (outcome.level === "clear") console.log(chalk.dim("    ClawVet found nothing to flag. That is not proof the skill is safe."));
  console.log();

  if (result.status === "failed") {
    console.log(chalk.yellow(`  Inspection incomplete: ${sanitizeTerminal(String(result.summary || "Could not inspect all referenced files.")).replace("ClawVet inspection incomplete: ", "")}`));
    console.log(chalk.yellow("  Read the parts ClawVet could not check before you install this skill."));
    console.log();
  } else if (result.summary) {
    // A gap the profile asks about lowers the verdict to warn; without this line
    // the report reads Grade A, no findings, WARN with no reason.
    console.log(chalk.yellow(`  ${sanitizeTerminal(String(result.summary))}`));
    console.log();
  }

  // Risk score
  // A skill with signs of an attack can score low: one critical finding is 30,
  // grade C. Green or yellow beside them reads as "probably fine".
  const gradeColor = outcome.level === "attack" ? chalk.red.bold : GRADE_COLORS[result.riskGrade] || chalk.white;
  console.log(
    `  Risk Score: ${gradeColor(`${Math.round(result.riskScore)}/100`)}  Grade: ${gradeColor(result.riskGrade)}`
  );
  console.log();

  printPermissions(locateCapabilities(result.capabilities, files));

  // Findings summary
  const fc = result.findingsCount;
  console.log("  Findings:");
  if (fc.critical)
    console.log(
      `    ${SEVERITY_COLORS.critical(` CRITICAL `)} ${fc.critical}`
    );
  if (fc.high)
    console.log(`    ${SEVERITY_COLORS.high("HIGH")}     ${fc.high}`);
  if (fc.medium)
    console.log(`    ${SEVERITY_COLORS.medium("MEDIUM")}   ${fc.medium}`);
  if (fc.low) console.log(`    ${SEVERITY_COLORS.low("LOW")}      ${fc.low}`);
  if (!fc.critical && !fc.high && !fc.medium && !fc.low) {
    console.log(`    ${chalk.green("No findings in inspected content.")}`);
  }
  console.log();

  // Detailed findings
  if (result.findings.length > 0) {
    console.log(chalk.bold("  Details:"));
    console.log();
    for (const f of result.findings) {
      const color = SEVERITY_COLORS[f.severity];
      const confStr = f.confidence != null ? ` ${Math.round(f.confidence * 100)}%` : "";
      console.log(`  ${color(`[${f.severity.toUpperCase()}${confStr}]`)} ${sanitizeTerminal(String(f.title))}`);
      console.log(`    ${chalk.dim(sanitizeTerminal(String(f.description)))}`);
      if (f.evidence) {
        console.log(`    Evidence: ${chalk.italic(sanitizeTerminal(String(f.evidence)))}`);
      }
      if (f.lineNumber) {
        console.log(`    ${formatLocation(f.lineNumber, files)}`);
      }
      if (f.fix) {
        console.log(`    Fix: ${chalk.green(sanitizeTerminal(String(f.fix)))}`);
      }
      console.log();
    }
  }

  console.log(chalk.bold("━".repeat(60)));
  console.log();
}
