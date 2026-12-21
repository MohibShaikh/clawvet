import type { Finding, SourceFile } from "../../types.js";
import { DataflowBudget, DataflowDeadline, type DataflowFrontend, type DataflowState } from "./ir.js";
import { analyzeProgram } from "./engine.js";
import { acquireParser, releaseParser } from "./parser.js";
import { pythonFrontend } from "./frontends/python.js";
import { javascriptFrontend, typescriptFrontend, tsxFrontend } from "./frontends/javascript.js";
import { shellFrontend } from "./frontends/shell.js";
import { prepareShellFacts, ShellFactsUnavailable } from "../facts/parser.js";
import { shellRuleFindings, shellRulesMayMatch } from "../facts/rules.js";

export { DataflowBudget, DataflowDeadline } from "./ir.js";
export type { DataflowFrontend, DataflowState, IRProgram, IRFunction, IRNode, LanguageSpecs, CallRule, AccessRule, TaintKind, TaintFlag } from "./ir.js";
export { analyzeProgram } from "./engine.js";

// One entry per language; the engine has no language cases.
const frontends: Partial<Record<SourceFile["language"], DataflowFrontend>> = {
  python: pythonFrontend, javascript: javascriptFrontend, typescript: typescriptFrontend, shell: shellFrontend,
};
// .tsx needs its own grammar; a fenced block has no extension and stays typescript.
const frontendFor = (source: SourceFile) =>
  source.language === "typescript" && /\.tsx$/i.test(source.path) ? tsxFrontend : frontends[source.language];

// An unlabeled fence is read as the language whose grammar parses it with the
// fewest errors, among those whose prefilter says it could hold a finding.
// Ties go to shell, the most common unlabeled code in a skill.
const GUESSES: DataflowFrontend[] = [shellFrontend, pythonFrontend, javascriptFrontend, typescriptFrontend];
async function guessFrontend(source: SourceFile): Promise<DataflowFrontend | undefined> {
  const candidates = GUESSES.filter((f) => !f.mayFind || f.mayFind(source.text) || (f === shellFrontend && shellRulesMayMatch(source.text)));
  if (candidates.length <= 1) return candidates[0];
  let best: { frontend: DataflowFrontend; errors: number } | undefined;
  for (const frontend of candidates) {
    const parser = await acquireParser(frontend.grammar);
    try {
      const tree = parser.parse(source.text);
      const errors = tree ? tree.rootNode.descendantsOfType("ERROR").length + (tree.rootNode.hasError ? 1 : 0) : Infinity;
      tree?.delete();
      if (!best || errors < best.errors) best = { frontend, errors };
    } finally {
      releaseParser(frontend.grammar, parser);
    }
  }
  return best?.frontend;
}

export const DATAFLOW_TRUNCATED_TITLE = "Dataflow analysis truncated";
/** Every file was analysed, but a solver precision cap merged or dropped some flows. Large ordinary code hits this. */
export const DATAFLOW_IMPRECISE_TITLE = "Dataflow analysis imprecise";

// Steps one skill's dataflow pass may take, and the wall-clock backstop. On the
// tune data (2023 MalSkillBench attacks, 1961 benign skills, 945 ClawHub
// versions) the most any one pass took was 132,533 steps (ClawHub
// web-search-plus 3.3.0, 590 ms for the whole gate); the 99th percentile was
// 92,505. 250,000 leaves about twice the largest. Dense synthetic code runs
// about 105 steps per ms here, so a pass that spends it all takes up to about
// 2.4 s. The wall limit only stops a host that has stalled.
export const DATAFLOW_STEPS = 250_000;
export const DATAFLOW_WALL_MS = 5000;

/**
 * `budget` shares one step allowance across calls (each decoded payload of a
 * skill draws on the same one); otherwise each call gets `budgetSteps`.
 */
export async function analyzeDataflow(sources: SourceFile[], options: { budgetMs?: number; budgetSteps?: number; budget?: DataflowBudget } = {}): Promise<Finding[]> {
  const wall = options.budgetMs ?? DATAFLOW_WALL_MS;
  let remaining = Number.isFinite(wall) ? Math.max(0, wall) : DATAFLOW_WALL_MS;
  const budget = options.budget ?? new DataflowBudget(options.budgetSteps ?? DATAFLOW_STEPS);
  // A shared budget still carries the previous call's deadline; each call sets its own below.
  budget.wallDeadline = Infinity;
  const findings: Finding[] = [];
  let truncated = false;
  let truncatedSource: SourceFile | undefined;
  let incompleteSource: SourceFile | undefined;
  let skippedSource: SourceFile | undefined;
  const state: DataflowState = { incomplete: false };
  // The engine reads text written into startup files with a bash parse, and
  // the engine is synchronous, so that parser must be ready before it runs.
  // A shell source loads the same grammar anyway, so it gets it up front. Any
  // other source gets it only when the engine asks: that source is then done
  // again, once, which spends its steps twice. Like the grammars below, the
  // load itself is outside the budget.
  let redone: SourceFile | undefined;
  for (let index = 0; index < sources.length; index++) {
    const source = sources[index];
    // The guess parses the fence once per candidate grammar; that time counts.
    const guessing = performance.now();
    const frontend = source.unlabeled ? await guessFrontend(source) : frontendFor(source);
    if (source.unlabeled) remaining -= performance.now() - guessing;
    if (!frontend) continue;
    // Shapes read from the shell facts (facts/rules.ts), ahead of the
    // prefilter: `rm -rf ~/` names no sink the dataflow engine knows.
    if (frontend.grammar === "bash" && redone !== source) {
      await prepareShellFacts();
      findings.push(...shellRuleFindings(source));
    }
    // Most fenced snippets name no API a finding needs; parsing them is the bulk of the cost.
    if (frontend.mayFind && !frontend.mayFind(source.text)) continue;
    if (remaining <= 0 || budget.spent) { truncated = true; truncatedSource ??= source; break; }
    // One-time WASM runtime and grammar loading happen outside the per-skill
    // analysis budget so a cold process does not silently truncate its first skill.
    if (frontend.grammar === "bash" || redone === source) await prepareShellFacts();
    const parser = await acquireParser(frontend.grammar);
    let again = false;
    const stepStart = performance.now();
    budget.wallDeadline = stepStart + remaining;
    const wasIncomplete = state.incomplete;
    const wasSkipped = state.skipped;
    let tree;
    try {
      // Cancel a parse that crosses the deadline, so one huge file cannot hold
      // the install hook past its budget. Returning true cancels (web-tree-sitter).
      const progressCallback = (() => budget.wallExpired()) as unknown as NonNullable<Parameters<typeof parser.parse>[2]>["progressCallback"];
      tree = parser.parse(source.text, null, { progressCallback });
      if (!tree) { truncated = true; truncatedSource ??= source; break; }
      const program = frontend.lower(tree.rootNode, source, budget, state);
      findings.push(...analyzeProgram(program, frontend.specs, budget, state));
    } catch (err) {
      // Out of budget mid-file: report truncation. Anything else is an
      // unexpected partial-tree shape and must not stop the rest of the scan,
      // but the file went unanalysed, so it is reported as incomplete.
      if (err instanceof DataflowDeadline) { truncated = true; truncatedSource ??= source; }
      else if (err instanceof ShellFactsUnavailable) {
        // Not a property of the skill: never reported as code left unread.
        if (redone === source) throw err;
        again = true;
      } else state.incomplete = state.skipped = true;
    } finally {
      remaining -= performance.now() - stepStart;
      tree?.delete();
      releaseParser(frontend.grammar, parser);
    }
    if (again) { redone = source; index--; continue; }
    if (!wasIncomplete && state.incomplete) incompleteSource ??= source;
    if (!wasSkipped && state.skipped) skippedSource ??= source;
    if (truncated) break;
    if (remaining <= 0 || budget.spent) { truncated = true; truncatedSource ??= source; break; }
  }
  // Across sources too: SKILL.md shows one API key in a dozen fenced examples.
  const keysSent = new Set<string>();
  const unique = findings.filter((f) => {
    const key = f.severity === "medium" && f.category === "data_exfiltration" ? / env (\w+)/.exec(f.evidence ?? "")?.[1] : undefined;
    if (!key) return true;
    if (keysSent.has(key)) return false;
    keysSent.add(key);
    return true;
  });
  findings.length = 0;
  findings.push(...unique);
  // Emit as category "coverage" (not "metadata") so risk-scorer, plugin
  // splitting, judge evidence, and gate policy do not silently drop it.
  if (truncated) {
    findings.push({
      category: "coverage",
      severity: "low",
      title: DATAFLOW_TRUNCATED_TITLE,
      description: budget.wallHit
        ? "The dataflow pass ran past its time limit; remaining code was not analysed."
        : "The per-skill dataflow work budget was spent; remaining code was not analysed.",
      ...(truncatedSource ? { evidence: truncatedSource.path, lineNumber: truncatedSource.startLine } : {}),
      analysisPass: "dataflow",
    });
  } else if (state.skipped) {
    findings.push({
      category: "coverage",
      severity: "low",
      title: DATAFLOW_TRUNCATED_TITLE,
      description: "Code nested too deeply for the dataflow limits was not analysed.",
      ...(skippedSource ? { evidence: skippedSource.path, lineNumber: skippedSource.startLine } : {}),
      analysisPass: "dataflow",
    });
  } else if (state.incomplete) {
    findings.push({
      category: "coverage",
      severity: "low",
      title: DATAFLOW_IMPRECISE_TITLE,
      description: "Code too large for the dataflow precision limits was analysed, but some flows may have been merged or dropped.",
      ...(incompleteSource ? { evidence: incompleteSource.path, lineNumber: incompleteSource.startLine } : {}),
      analysisPass: "dataflow",
    });
  }
  return findings;
}
