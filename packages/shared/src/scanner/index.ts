import type { BundledFile, Finding, Recommendation, ScanPass, ScanResult, ScanTimings } from "../types.js";
import { parseSkill, stripBom } from "./skill-parser.js";
import { runStaticAnalysis } from "./static-analysis.js";
import { validateMetadata } from "./metadata-validator.js";
import { checkDependencies } from "./dependency-checker.js";
import { detectTyposquats } from "./typosquat-detector.js";
import { applyContext, onlyTrustedInstallers } from "./context-classifier.js";
import { detectCoercion } from "./coercion.js";
import { findLookalike, findTampering } from "./tampering.js";
import { calculateRiskScore, getRiskGrade, countFindings } from "./risk-scorer.js";
import { getCached, setCached } from "./cache.js";
import { codeLines, collectSources } from "./sources.js";
import { prepareShellFacts } from "./facts/parser.js";
import { normalizeShell } from "./facts/normalize.js";
import { analyzeDataflow, DataflowBudget, DATAFLOW_IMPRECISE_TITLE, DATAFLOW_STEPS, DATAFLOW_TRUNCATED_TITLE, DATAFLOW_WALL_MS } from "./dataflow/index.js";
import { analyzeDeobfuscatedStatic, deobfuscateSources } from "./deobfuscate.js";
import { extractCapabilities, refreshBehaviours } from "./capabilities.js";

export interface ScanOptions {
  semantic?: boolean;
  semanticAnalyzer?: (content: string) => Promise<Finding[]>;
  ignorePatterns?: string[];
  skipCache?: boolean;
  /** Fallback name when SKILL.md frontmatter is missing `name`. Typically the folder basename. */
  skillName?: string;
  /**
   * Files the CLI appended to `content` (AssemblyResult.coverage.files). Their
   * lines are code to the code-only rules and the context pass. Without it only
   * fenced blocks are code, which is right for a bare SKILL.md.
   */
  files?: BundledFile[];
  /**
   * Record per-pass durations in `result.timings`. Off by default: the result
   * is then exactly what it was before timings existed. Timings never enter
   * the cache key or the cached entry.
   */
  timings?: boolean;
  /**
   * Wall-clock backstop in ms for Tree-sitter dataflow analysis (default
   * DATAFLOW_WALL_MS). A step budget normally stops the pass first, so the
   * verdict does not depend on how fast or busy the machine is.
   */
  dataflowBudgetMs?: number;
  /**
   * Runs the main dataflow pass somewhere else, such as another thread, while
   * this one does the rest. Undefined, now or as the result, means it did not:
   * the scan then runs the pass itself.
   */
  dataflowElsewhere?: (...args: Parameters<typeof analyzeDataflow>) => Promise<Finding[] | undefined> | undefined;
}

/** Lap timer for ScanOptions.timings: each lap is the time since the previous one. */
function lapTimer(): { lap(pass: ScanPass): void; done(): ScanTimings } {
  const start = performance.now();
  let last = start;
  const passes: ScanTimings["passes"] = {};
  return {
    lap(pass) { const now = performance.now(); passes[pass] = now - last; last = now; },
    done() { return { totalMs: performance.now() - start, passes }; },
  };
}

// The report's thresholds. A gate may block lower via --block-at.
export function recommend(riskScore: number): Recommendation {
  return riskScore >= 76 ? "block" : riskScore >= 26 ? "warn" : "approve";
}

// Code the dataflow pass never reached cannot be cleared by a low score: the
// CLI's coverage policy asks about it, and a library caller gets the same.
function recommendFor(riskScore: number, findings: Finding[]): Recommendation {
  const scored = recommend(riskScore);
  return scored === "approve" && findings.some((f) => f.title === DATAFLOW_TRUNCATED_TITLE) ? "warn" : scored;
}

/**
 * The same result over a different finding set, for passes that run after the
 * scan: network lookups that add findings, baselines that remove them. The
 * context pass is not re-run; added findings are not dual-use capabilities.
 */
export function rescore(result: ScanResult, findings: Finding[]): ScanResult {
  const riskScore = calculateRiskScore(findings);
  return { ...result, findings, riskScore, riskGrade: getRiskGrade(riskScore),
    findingsCount: countFindings(findings), recommendation: recommendFor(riskScore, findings),
    ...(result.capabilities ? { capabilities: refreshBehaviours(result.capabilities, findings) } : {}) };
}

export async function scanSkill(
  content: string,
  options: ScanOptions = {}
): Promise<ScanResult> {
  // A UTF-8 byte-order mark ahead of the frontmatter hid it from the parser.
  // The CLI's TextDecoder drops it; a string passed in directly keeps it.
  content = stripBom(content);
  if (options.semantic && !options.semanticAnalyzer) {
    throw new Error("Semantic analysis requested without a semantic analyzer");
  }
  // Provider identity/configuration may change: semantic results are never cached.
  const timer = options.timings ? lapTimer() : undefined;
  const cacheable = !options.skipCache && !options.semantic;
  const cacheKey = cacheable
    ? JSON.stringify([content, options.ignorePatterns ?? [], options.skillName ?? null, options.files ?? [], options.dataflowBudgetMs ?? null])
    : "";
  if (cacheable) {
    const cached = getCached(cacheKey);
    if (cached) {
      return timer ? { ...cached, cached: true, timings: timer.done() } : { ...cached, cached: true };
    }
  }

  const files = options.files ?? [];
  const lines = content.split("\n");
  const skill = parseSkill(content, files, lines);
  timer?.lap("parseSkill");
  const allFindings: Finding[] = [];

  const code = codeLines(skill, files, lines);
  const sources = collectSources(skill, files, lines);
  // The author writes the frontmatter, so a skill could claim another's name and
  // with it that skill's folder. The caller's name wins when there is one.
  const installedAs = options.skillName ?? skill.frontmatter.name;
  const dataflowOptions = { budgetMs: options.dataflowBudgetMs, skill: installedAs };
  const elsewhere = options.dataflowElsewhere?.(sources, dataflowOptions)?.catch(() => undefined);
  const deob = deobfuscateSources(sources, content);
  // Shell words split by quotes or backslashes, written plainly, are read by
  // the pattern pass like a constant-folded copy (facts/normalize.ts). Dataflow
  // parses the original, where tree-sitter already joins them; given the copy
  // too, it reported each flow twice.
  const normalized: typeof deob.folded = [];
  if (sources.some((s) => s.language === "shell" || s.unlabeled)) {
    await prepareShellFacts();
    for (const source of sources) {
      if (source.language !== "shell" && !source.unlabeled) continue;
      const copy = normalizeShell(source);
      if (copy) normalized.push(copy);
    }
  }
  allFindings.push(...runStaticAnalysis(skill, files, { code, lines }));
  allFindings.push(...analyzeDeobfuscatedStatic(normalized.length ? { ...deob, folded: [...deob.folded, ...normalized] } : deob, allFindings));
  allFindings.push(...detectCoercion(lines, code));
  const place = (line: number) => files.find((f) => line >= f.startLine && line <= f.endLine)?.path ?? "SKILL.md";
  allFindings.push(...findTampering(lines, code, place), ...findLookalike(lines, place));
  timer?.lap("staticAnalysis");
  allFindings.push(...validateMetadata(skill, files));
  timer?.lap("metadata");

  if (options.semantic && options.semanticAnalyzer) {
    const semanticFindings = await options.semanticAnalyzer(content);
    allFindings.push(...semanticFindings);
    timer?.lap("semantic");
  }

  allFindings.push(...checkDependencies(skill));
  timer?.lap("dependencies");

  if (skill.frontmatter.name) {
    allFindings.push(...detectTyposquats(skill.frontmatter.name));
    timer?.lap("typosquat");
  }

  // Filter out ignored patterns. Disqualifying indicators of compromise (such
  // as curated C2 IPs or known malicious packages) can never be ignored.
  const ignored = (f: Finding) =>
    !f.disqualifying &&
    (options.ignorePatterns?.some((ig) => f.title === ig || f.category === ig) ?? false);
  const filteredFindings = options.ignorePatterns?.length
    ? allFindings.filter((f) => !ignored(f))
    : allFindings;

  // Context pass: downweight dual-use capabilities that have no exfil/exec sink.
  // It uses code lines to tell a real use of a credential or exfil channel from
  // a mention of one in prose or frontmatter.
  // Dataflow findings join after it: each one is already a proven flow from a
  // source to a sink, which is what that pass looks for between regex hits.
  // A vendor's documented one-line installer is exempt here as it is in the
  // regex and coverage layers, so the three never disagree about `curl | sh`.
  const vendorInstaller = (f: Finding) => f.category === "remote_code_execution" && f.lineNumber != null && onlyTrustedInstallers(lines[f.lineNumber - 1] ?? "");
  const dataflow = ((await elsewhere) ?? await analyzeDataflow(sources, dataflowOptions)).filter((f) => !ignored(f) && !vendorInstaller(f));
  const deobDataflow: Finding[] = [];
  if (deob.decoded.length > 0 || deob.folded.length > 0 || deob.dropped) {
    // Decoded and folded copies get a share of the main pass's budget. All
    // decoded payloads draw on one allowance, so splitting a payload into many
    // does not buy more steps.
    const wallMs = options.dataflowBudgetMs ?? DATAFLOW_WALL_MS;
    const seenDf = new Set(dataflow.map((f) => `${f.title}\u0000${f.lineNumber ?? ""}\u0000${f.evidence ?? ""}`));
    // A copy that ran out of budget hid whatever came after the cut, which is
    // where a padded payload puts it. Report it as the main pass would.
    let cut: Finding | undefined;
    const pushDf = (hits: Finding[], fixedLine?: number) => {
      for (const f of hits) {
        if (f.title === DATAFLOW_TRUNCATED_TITLE) { cut ??= fixedLine !== undefined ? { ...f, lineNumber: fixedLine } : f; continue; }
        if (f.title === DATAFLOW_IMPRECISE_TITLE || ignored(f) || vendorInstaller(f)) continue;
        const mapped = fixedLine !== undefined ? { ...f, lineNumber: fixedLine } : f;
        const key = `${mapped.title}\u0000${mapped.lineNumber ?? ""}\u0000${mapped.evidence ?? ""}`;
        if (seenDf.has(key)) continue;
        seenDf.add(key);
        deobDataflow.push(mapped);
      }
    };
    if (deob.folded.length > 0) {
      pushDf(await analyzeDataflow(deob.folded.map((f) => f.source), { budgetMs: wallMs / 2, budgetSteps: DATAFLOW_STEPS / 2, skill: installedAs }));
    }
    const decodedBudget = new DataflowBudget(DATAFLOW_STEPS / 2);
    const decodedStart = performance.now();
    for (const item of deob.decoded) {
      const childSource = { ...item.source, startLine: 1, endLine: item.source.text.split("\n").length };
      const budgetMs = Math.max(0, wallMs / 2 - (performance.now() - decodedStart));
      pushDf(await analyzeDataflow([childSource], { budgetMs, budget: decodedBudget, skill: installedAs }), item.originLine);
    }
    if (deob.dropped) {
      cut ??= {
        category: "coverage",
        severity: "low",
        title: DATAFLOW_TRUNCATED_TITLE,
        description: `${deob.dropped.count} encoded payload(s) were not decoded because the decoding limits were reached; they were not analysed.`,
        lineNumber: deob.dropped.line,
        analysisPass: "dataflow",
      };
    }
    if (cut && !dataflow.some((f) => f.title === DATAFLOW_TRUNCATED_TITLE)) {
      deobDataflow.push({ ...cut, description: `Decoded or constant-folded code: ${cut.description}` });
    }
  }
  timer?.lap("dataflow");
  const contextFindings = [...applyContext(filteredFindings, code), ...dataflow, ...deobDataflow];
  timer?.lap("context");

  const riskScore = calculateRiskScore(contextFindings);
  const riskGrade = getRiskGrade(riskScore);
  // Report what was scored. Showing the pre-context findings would explain the
  // score wrong: a promoted envelope pair would read as two mediums next to a
  // score only a high can produce.
  const findingsCount = countFindings(contextFindings);

  const recommendation = recommendFor(riskScore, contextFindings);
  timer?.lap("riskScore");
  const capabilitySources = deob.decoded.length > 0 || deob.folded.length > 0
    ? [...sources, ...deob.decoded.map((d) => d.source), ...deob.folded.map((f) => f.source)]
    : sources;
  const capabilities = extractCapabilities(capabilitySources, contextFindings, { declaredEnv: skill.frontmatter.metadata?.openclaw?.requires?.env });
  timer?.lap("capabilities");

  const result: ScanResult = {
    skillName: skill.frontmatter.name || options.skillName || "unknown",
    skillVersion: skill.frontmatter.version,
    skillSource: "local",
    status: "complete",
    riskScore,
    riskGrade,
    findingsCount,
    findings: contextFindings,
    recommendation,
    capabilities,
  };

  if (cacheable) {
    setCached(cacheKey, result);
  }

  return timer ? { ...result, timings: timer.done() } : result;
}

export { parseSkill, parseFences, normalizeFrontmatter, stripBom } from "./skill-parser.js";
export { extractCapabilities, diffCapabilities, newPermissions, refreshBehaviours, riskySite, siteOf, type CapabilityChange } from "./capabilities.js";
export { lineIndex, countNewlines } from "./lines.js";
export { collectSources, codeLines, languageOf, isCode } from "./sources.js";
export { extractPinnedDependencies, type PinnedDependency } from "./manifests.js";
export { isTrustedInstallerUrl, onlyTrustedInstallers } from "./context-classifier.js";
export { runStaticAnalysis } from "./static-analysis.js";
export { validateMetadata } from "./metadata-validator.js";
export { checkDependencies } from "./dependency-checker.js";
export { detectTyposquats } from "./typosquat-detector.js";
export { calculateRiskScore, getRiskGrade, countFindings } from "./risk-scorer.js";
export {
  configureDataflowParser, getDataflowParserTimings, warmupDataflowRuntime,
  type DataflowParserConfig, type DataflowParserTimings, type DataflowParserTimingEvent,
} from "./dataflow/parser.js";
export { DATAFLOW_IMPRECISE_TITLE, DATAFLOW_TRUNCATED_TITLE } from "./dataflow/index.js";
export { deobfuscateSources, analyzeDeobfuscatedStatic, isPrintableText, type DecodedPayload, type FoldedSource, type DeobfuscationResult } from "./deobfuscate.js";
