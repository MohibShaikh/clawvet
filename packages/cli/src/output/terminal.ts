import chalk from "chalk";
import type { BundledFile, Capability, ScanResult, Severity } from "@clawvet/shared";
import type { AssemblyResult } from "../assemble.js";
import { scanOutcome, type OutcomeLevel, type Place } from "../outcome.js";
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


/** What the code reaches. Risky behaviour is already in the list above it, so only --all repeats it here. */
function printPermissions(all: Capability[] | undefined, everything?: boolean): void {
  const capabilities = everything ? all : all?.filter((c) => c.kind !== "behavior");
  if (!capabilities?.length) return;
  console.log("  What its code can reach:");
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

const OUTCOME_COLORS: Record<OutcomeLevel, (s: string) => string> = { attack: chalk.bgRed.white.bold, review: chalk.bgYellow.black.bold, clear: chalk.bgGreen.black.bold };
const at = ({ file, line }: Place) => `${file}${line ? `:${line}` : ""}`;
const places = (entry: { places: Place[]; morePlaces: number }) => entry.places.map(at).join(", ") + (entry.morePlaces ? ` and ${entry.morePlaces} more` : "");
const NOT_CHECKED = 3;

/** The report people read: the result, what is worth opening, and what was not checked. `all` adds every finding. */
export function printScanResult(result: ScanResult & { coverage?: AssemblyResult["coverage"] }, options: { all?: boolean } = {}): void {
  const outcome = scanOutcome(result);
  const label = (result as { target?: string }).target === "plugin" ? "plugin" : "skill";
  const version = result.skillVersion ? ` ${sanitizeTerminal(String(result.skillVersion))}` : "";
  console.log();
  console.log(chalk.bold(`  ClawVet: ${label} ${sanitizeTerminal(String(result.skillName ?? "unknown"))}${version}`));
  console.log(`  Result: ${OUTCOME_COLORS[outcome.level](` ${outcome.title.toUpperCase()} `)}`);
  if (outcome.level === "clear") console.log(chalk.dim("  ClawVet found nothing to flag. That is not proof the skill is safe."));
  console.log();

  for (const item of outcome.items) {
    const where = places(item);
    console.log(`  ${SEVERITY_COLORS[item.severity](item.what)}${where ? `  ${chalk.dim(where)}` : ""}`);
    if (item.code) console.log(`    ${chalk.italic(sanitizeTerminal(item.code))}`);
    console.log(`    ${item.check}`);
  }
  if (outcome.items.length) console.log();

  if (outcome.notChecked.length) {
    console.log("  ClawVet could not check these, so read them yourself:");
    const shown = options.all ? outcome.notChecked : outcome.notChecked.slice(0, NOT_CHECKED);
    for (const gap of shown) console.log(`    - ${gap.why}  ${chalk.dim(places(gap))}`);
    if (outcome.notChecked.length > shown.length) console.log(chalk.dim(`    and ${outcome.notChecked.length - shown.length} more`));
    console.log();
  }

  printPermissions(locateCapabilities(result.capabilities, result.coverage?.files), options.all);
  if (options.all) printFindings(result);
  const gradeColor = outcome.level === "attack" ? chalk.red.bold : GRADE_COLORS[result.riskGrade] || chalk.white;
  // The grade adds up findings, so an attack in one short script can get an A.
  if (options.all) console.log(`  Risk Score: ${gradeColor(`${Math.round(result.riskScore)}/100`)}  Grade: ${gradeColor(result.riskGrade)}\n`);
  else if (outcome.minor) console.log(chalk.dim(`  ${outcome.minor} minor note${outcome.minor === 1 ? "" : "s"}, use --all to see ${outcome.minor === 1 ? "it" : "them"}\n`));
}

function printFindings(result: ScanResult & { coverage?: AssemblyResult["coverage"] }): void {
  console.log(chalk.bold(`  Every finding (${result.findings.length}):`));
  console.log();
  for (const f of result.findings) {
    const confidence = f.confidence != null ? ` ${Math.round(f.confidence * 100)}%` : "";
    console.log(`  ${SEVERITY_COLORS[f.severity](`[${f.severity.toUpperCase()}${confidence}]`)} ${sanitizeTerminal(String(f.title))}`);
    console.log(`    ${chalk.dim(sanitizeTerminal(String(f.description)))}`);
    if (f.evidence) console.log(`    Evidence: ${chalk.italic(sanitizeTerminal(String(f.evidence)))}`);
    if (f.lineNumber) console.log(`    ${formatLocation(f.lineNumber, result.coverage?.files)}`);
    if (f.fix) console.log(`    Fix: ${chalk.green(sanitizeTerminal(String(f.fix)))}`);
    console.log();
  }
}
