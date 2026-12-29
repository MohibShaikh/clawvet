import type { BundledFile } from "@clawvet/shared";
import { readFileSync, existsSync, statSync, realpathSync } from "node:fs";
import { resolve, join, basename, dirname, isAbsolute, relative, sep } from "node:path";
import chalk from "chalk";
import { prepareShellFacts, rescore, scanSkill } from "@clawvet/shared";
import { locateCapabilities, printScanResult } from "../output/terminal.js";
import { printJsonResult } from "../output/json.js";
import { printSarifResult } from "../output/sarif.js";
import { assembleSkill, assembleWithFacts, judgeContent, judgeFiles, ASSEMBLY_LIMITS, type AssemblyResult } from "../assemble.js";
import { assemblePlugin, detectPlugin, pluginCapabilities, splitPluginFindings } from "../plugin.js";
import { applyCoverage, failsAt, gateAction, type FailOn } from "../local-scan.js";
import { asAction, classifyV2, judgeFloors, RECOMMENDATION } from "../decide.js";
import { withDataflowGap } from "../policy.js";
import { createSemanticJudge, judgmentGap, resolveSemanticConfig, type SemanticMetrics } from "../semantic/judge.js";
import { buildEvidence, createJudgeV2, type JudgedV2 } from "../semantic/judge2.js";
import { canSettleOffline, createContractJudge, type ContractContext } from "../semantic/contract-judge.js";
import { narrowFloors } from "../semantic/narrow-floors.js";
import { createNarrowJudge } from "../semantic/narrow-judge.js";
import { acceptCoverage, finishScan, startOsv, type PassOptions } from "../passes.js";
import { createBaseline, loadBaselines, type SuppressedItem } from "../suppress.js";
import { writeDocument } from "../review.js";
import { EXIT_ERROR } from "../exit-codes.js";
import { fetchRemoteBundle } from "../remote.js";

export interface ScanOptions {
  format?: "terminal" | "json" | "sarif";
  failOn?: FailOn;
  all?: boolean;
  semantic?: boolean;
  semanticRuns?: number;
  semanticTimeoutMs?: number;
  semanticCache?: boolean;
  baseline?: string;
  writeBaseline?: string;
  reason?: string;
  expires?: string;
  osv?: boolean;
  osvCache?: boolean;
  remote?: boolean;
  /** Set by the --remote path: the slug or repo the bundle came from. */
  remoteName?: string;
  remoteSource?: "clawhub" | "url";
  quiet?: boolean;
  strict?: boolean;
}

export async function scanCommand(
  target: string,
  options: ScanOptions
): Promise<void> {
  // Resolve the judge before reading anything, so a missing key fails fast and
  // no scan is reported as if it had included a semantic check.
  // Under the default profile the v2 judge decides, as in the gate; --strict
  // keeps the earlier judge, which only adds findings.
  let judge: ReturnType<typeof createSemanticJudge> | undefined;
  let narrow = false;
  let judgeV2: ((content: string, evidence: ReturnType<typeof buildEvidence>, timeoutMs?: number, context?: ContractContext) => Promise<JudgedV2>) | undefined;
  let semanticCascade = false;
  if (options.semantic) {
    try {
      const config = resolveSemanticConfig(process.env, {
        timeoutMs: options.semanticTimeoutMs ?? 60_000,
        runs: options.semanticRuns ?? 1,
        cache: options.semanticCache ?? false,
      });
      if (options.strict) judge = createSemanticJudge(config);
      else {
        narrow = config.mode === "narrow";
        judgeV2 = config.mode === "contract" ? createContractJudge(config) : config.mode === "narrow" ? createNarrowJudge(config) : createJudgeV2(config);
        semanticCascade = config.cascade ?? false;
      }
    } catch (err) {
      console.error(`Semantic analysis unavailable: ${err instanceof Error ? err.message : "invalid configuration"} No scan was performed.`);
      console.error("Set ANTHROPIC_API_KEY, or CLAWVET_LLM_PROVIDER=openai with CLAWVET_LLM_MODEL and CLAWVET_LLM_BASE_URL for an OpenAI-compatible or local model.");
      process.exitCode = EXIT_ERROR;
      return;
    }
  }
  // The judge is resolved first so a missing key fails before any download.
  if (options.remote) return scanRemote(target, options);
  let content: string;
  let assembly: AssemblyResult | undefined;
  let fallbackName: string | undefined;
  // Set only for a local bundle: baselines bind to its files.
  let skillRoot: string | undefined;
  // A directory with no SKILL.md and a plugin manifest is scanned as a plugin.
  let plugin = false;

  { // A local folder or SKILL.md; --remote arrives here with its extracted bundle.
    const skillPath = resolve(target);
    let skillFile = skillPath;
    let skillDir: string | undefined;

    if (
      existsSync(skillPath) &&
      statSync(skillPath).isDirectory() &&
      existsSync(join(skillPath, "SKILL.md"))
    ) {
      skillDir = skillPath;
      skillFile = join(skillPath, "SKILL.md");
    }

    let pluginInfo: ReturnType<typeof detectPlugin>;
    if (!skillDir && existsSync(skillPath) && statSync(skillPath).isDirectory() && (pluginInfo = detectPlugin(skillPath))) {
      plugin = true;
      skillDir = skillPath;
      if (judge || judgeV2) {
        console.error("Semantic analysis reads skills; this plugin gets the static checks only.");
        judge = judgeV2 = undefined;
      }
    }

    if (!plugin && (!existsSync(skillFile) || statSync(skillFile).isDirectory())) {
      if (!existsSync(skillPath)) {
        console.error(`Error: Cannot find SKILL.md at ${skillFile}. There is nothing there.`);
        console.error(`Hint: To check a skill from ClawHub or GitHub, add --remote.`);
      } else {
        console.error(`Error: Cannot find SKILL.md at ${skillFile}`);
        console.error(`Hint: If this is a directory of skills, use 'clawvet audit --dir ${target}' instead.`);
      }
      process.exit(EXIT_ERROR);
    }

    skillRoot = skillDir || dirname(skillFile);
    await prepareShellFacts();
    assembly = await assembleWithFacts(() => (plugin ? assemblePlugin(skillRoot, pluginInfo) : assembleSkill(skillRoot, undefined, basename(skillFile))));
    content = assembly.content;
    fallbackName = plugin ? pluginInfo?.id ?? options.remoteName ?? basename(skillRoot) : options.remoteName ?? basename(dirname(skillFile));
  }

  // Load .clawvetban — block skills by name, author, or slug (even without frontmatter)
  const banFile = join(process.cwd(), ".clawvetban");
  if (existsSync(banFile)) {
    const banEntries = readFileSync(banFile, "utf-8")
      .split("\n")
      .map((l) => l.trim().toLowerCase())
      .filter((l) => l && !l.startsWith("#"));

    const fmMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    const fmText = fmMatch ? fmMatch[1].toLowerCase() : "";
    const targetLower = (options.remoteName ?? target).toLowerCase();
    const fallbackLower = (fallbackName ?? "").toLowerCase();
    for (const ban of banEntries) {
      if (
        targetLower.includes(ban) ||
        (fallbackLower && fallbackLower.includes(ban)) ||
        (fmText && (
          fmText.includes(`name: ${ban}`) ||
          fmText.includes(`author: ${ban}`) ||
          fmText.includes(`slug: ${ban}`)
        ))
      ) {
        console.error(
          chalk.bgRed.white.bold(` BANNED `) +
          chalk.red(` Skill matches ban list entry: ${ban}`)
        );
        console.error(chalk.dim(`  Source: ${banFile}`));
        process.exit(1);
      }
    }
  }

  // Load .clawvetignore
  const ignoreFile = join(process.cwd(), ".clawvetignore");
  const ignorePatterns: string[] = [];
  if (existsSync(ignoreFile)) {
    const lines = readFileSync(ignoreFile, "utf-8").split("\n");
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith("#")) {
        ignorePatterns.push(trimmed);
      }
    }
    if (ignorePatterns.length > 0) {
      let insideSkill = false;
      if (skillRoot) {
        try {
          const rel = relative(realpathSync(skillRoot), realpathSync(ignoreFile));
          insideSkill = rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
        } catch { /* ignore resolution error */ }
      }
      if (insideSkill) {
        console.error(
          `Warning: loading ${ignorePatterns.length} ignore pattern(s) from ${ignoreFile}, which is inside the scanned skill directory. Untrusted skills can ship .clawvetignore to hide non-disqualifying findings; run clawvet from outside the skill folder.`
        );
      } else {
        console.error(
          `Note: applying ${ignorePatterns.length} ignore pattern(s) from ${ignoreFile}.`
        );
      }
    }
  }

  if (options.writeBaseline && !options.reason?.trim()) {
    console.error("--write-baseline needs --reason: say why these findings are accepted.");
    process.exitCode = EXIT_ERROR;
    return;
  }
  const passes: PassOptions = { skillRoot, ...(options.osv ? { osv: { cache: options.osvCache } } : {}) };
  if (options.baseline) {
    try { passes.baseline = loadBaselines(options.baseline, { skillRoot: skillRoot! }); }
    catch (err) {
      console.error(err instanceof Error ? err.message : "Cannot load baseline");
      process.exitCode = EXIT_ERROR;
      return;
    }
  }
  let suppressed: SuppressedItem[] = [];
  if (assembly) {
    const accepted = acceptCoverage(assembly, passes);
    assembly = accepted.assembly;
    suppressed = accepted.suppressed;
  }
  const osv = startOsv(content, assembly?.coverage.files ?? [], passes.osv);

  // Judge findings are added after the scan, not through the context pass: the
  // judge has already weighed context, and that pass downweights dual-use findings.
  const judging = judge?.(content);
  judging?.catch(() => {});
  let scanned: Awaited<ReturnType<typeof scanSkill>>;
  // --strict's judge adds findings only; its cost still belongs in the JSON.
  let strictMetrics: SemanticMetrics | undefined;
  try {
    scanned = await scanSkill(content, {
      ignorePatterns: ignorePatterns.length ? ignorePatterns : undefined,
      skillName: fallbackName,
      files: assembly?.coverage.files,
      ...(plugin ? { dataflowBudgetMs: 2000 } : {}),
    });
    if (judging) {
      const judgment = await judging;
      const gap = judgmentGap(judgment);
      strictMetrics = judgment.metrics;
      console.error(`Semantic judge: ${judgment.verdict} (confidence ${judgment.confidence.toFixed(2)})${gap ? `. Incomplete: ${gap}` : "."}`);
      if (judgment.findings.length) scanned = rescore(scanned, [...scanned.findings, ...judgment.findings]);
      // A non-benign verdict never reads as a pass, even when its findings score low.
      if (judgment.verdict !== "benign" && !gap && scanned.recommendation === "approve") scanned = { ...scanned, recommendation: "warn" as const };
    }
  } catch (err) {
    if (!judging) throw err;
    console.error(`Semantic analysis failed: ${err instanceof Error ? err.message : "unknown error"} No result was reported.`);
    process.exitCode = EXIT_ERROR;
    return;
  }
  const finished = await finishScan(scanned, assembly, osv, passes);
  suppressed = [...suppressed, ...finished.suppressed];
  // A plugin is scored on the findings that mean something in plugin code, as
  // in the gate; the rest stay visible in JSON as `advisory`.
  let advisory: typeof scanned.findings = [];
  if (plugin && assembly) {
    const split = splitPluginFindings(finished.result.findings, assembly.coverage.files);
    advisory = split.advisory;
    finished.result = rescore(finished.result, split.decisive);
    if (finished.result.capabilities) finished.result.capabilities = [...finished.result.capabilities, ...pluginCapabilities(assembly)];
  }
  if (finished.osvErrors.length) console.error(`OSV lookup incomplete: ${finished.osvErrors.join("; ")}`);

  if (options.writeBaseline && assembly && skillRoot) {
    // Written from the result before suppression is applied, so re-running with
    // an old baseline and writing a new one carries every accepted entry forward.
    try {
      writeDocument(skillRoot, options.writeBaseline, createBaseline(scanned, assembly, { skillRoot, reason: options.reason!, expiresAt: options.expires }));
      console.error(`Wrote baseline accepting ${scanned.findings.length} findings and ${assembly.coverage.issues.length + assembly.coverage.warnings.length} coverage gaps to ${options.writeBaseline}.`);
    } catch (err) {
      console.error(`Cannot write baseline: ${err instanceof Error ? err.message : "unknown error"}`);
      process.exitCode = EXIT_ERROR;
      return;
    }
  }

  if (assembly) assembly = withDataflowGap(finished.result.findings, assembly);

  const profile = options.strict ? "strict" : "default";
  let covered = assembly ? applyCoverage(finished.result, assembly, profile) : finished.result;
  // For `prediction`, which says what the gate would do with the same skill.
  let gate = assembly ? gateAction(finished.result, assembly, profile) : undefined;
  if (judgeV2) {
    // The judge weighs the static evidence and decides the recommendation, with
    // the gate's floors. Inspection that was incomplete still fails the scan.
    const gaps = assembly ? [...assembly.coverage.issues, ...assembly.coverage.warnings] : [];
    const evidence = buildEvidence(finished.result, gaps, { content, files: assembly?.coverage.files });
    const staticAction = asAction(covered.recommendation); // decided in applyCoverage
    const { disqualified, findingsBlock } = judgeFloors(finished.result, gaps);
    const offline = semanticCascade ? canSettleOffline({ result: finished.result, gaps }) : { settled: false as const };
    if (offline.settled) {
      gate = offline.classified.action;
      console.error(`Semantic judge: ${offline.classified.verdict} (${offline.classified.why}).`);
      covered = { ...covered, recommendation: RECOMMENDATION[offline.classified.action],
        semantic: { verdict: offline.classified.verdict, why: offline.classified.why } } as typeof covered;
    } else {
      let judged: JudgedV2;
      const readable = narrow && assembly ? judgeContent(assembly) : content;
      try {
        judged = await judgeV2(readable, evidence, undefined, {
          capabilities: finished.result.capabilities,
          gaps,
          staticAction,
          disqualified,
          findingsBlock,
        });
      }
      catch (err) {
        console.error(`Semantic analysis failed: ${err instanceof Error ? err.message : "unknown error"} No result was reported.`);
        process.exitCode = EXIT_ERROR;
        return;
      }
      const facts = { judgment: judged.judgment, truncated: judged.truncated, disqualified, gaps, evidence, findingsBlock,
        floors: narrow && assembly ? narrowFloors(judgeFiles(assembly)) : [] };
      const c = classifyV2({ ...facts, staticAction });
      gate = classifyV2({ ...facts, staticAction: gate ?? staticAction }).action;
      console.error(`Semantic judge: ${c.verdict} (${c.why}).`);
      const withFindings = judged.judgment.findings.length ? rescore(covered, [...covered.findings, ...judged.judgment.findings]) : covered;
      covered = { ...withFindings, status: covered.status, recommendation: RECOMMENDATION[c.action],
        semantic: { verdict: c.verdict, why: c.why, ...(judged.metrics ? { metrics: judged.metrics } : {}) } } as typeof covered;
    }
  }
  // Accepted items stay visible in machine output, so a baseline never hides
  // what it accepted.
  const result = {
    ...covered,
    ...(options.remoteSource ? { skillSource: options.remoteSource } : {}),
    ...(suppressed.length ? { suppressed } : {}),
    ...(plugin ? { target: "plugin" as const, advisory } : {}),
    ...(strictMetrics ? { semantic: { metrics: strictMetrics } } : {}),
  };

  if (!options.quiet) {
    if (options.format === "sarif") {
      // Code scanning resolves artifact paths from the repository root, which
      // in CI is the working directory. A skill outside it keeps skill-relative paths.
      const root = skillRoot ? relative(process.cwd(), skillRoot).split(sep).join("/") || "." : undefined;
      printSarifResult(result, { root: root === ".." || root?.startsWith("../") || (root && isAbsolute(root)) ? undefined : root, profile });
    } else if (options.format === "json") {
      printJsonResult({ ...result, capabilities: locateCapabilities(result.capabilities, (result as { coverage?: { files?: BundledFile[] } }).coverage?.files) }, gate);
    } else {
      printScanResult(result, { all: options.all });
    }
  }

  // Set the code and return rather than exit: process.exit() here cut piped
  // output off at the 64 KiB pipe buffer before Node finished writing it.
  // Under --fail-on attack an incomplete inspection is reported, not failed.
  if (result.status === "failed" && (options.failOn !== "attack" || options.strict)) {
    process.exitCode = 1;
    return;
  }

  const failOn = options.failOn || (options.quiet ? "high" : undefined);
  if (failOn && failsAt(result, failOn)) process.exitCode = 1;
}

// Download the whole bundle into a private temp dir and scan it as a local
// folder, so a complete remote bundle can pass. Fetch, archive and limit
// problems mean nothing was inspected: exit 2 with empty stdout.
async function scanRemote(target: string, options: ScanOptions): Promise<void> {
  let bundle: Awaited<ReturnType<typeof fetchRemoteBundle>>;
  try {
    bundle = await fetchRemoteBundle(target, { log: (line) => process.stderr.write(line) });
  } catch (err) {
    console.error(`Remote scan did not run: ${err instanceof Error ? err.message : "fetch failed"}`);
    process.exitCode = EXIT_ERROR;
    return;
  }
  // Remove the download on every way out: return, throw, process.exit (the
  // ban list exits directly) and Ctrl-C.
  const interrupted = (signal: NodeJS.Signals) => { bundle.cleanup(); process.exit(signal === "SIGINT" ? 130 : 143); };
  process.once("SIGINT", interrupted);
  process.once("SIGTERM", interrupted);
  process.once("exit", bundle.cleanup);
  try {
    if (!existsSync(join(bundle.root, "SKILL.md")) && !detectPlugin(bundle.root)) {
      console.error(`Remote scan did not run: the downloaded bundle for "${target}" has no SKILL.md or plugin manifest at its root.`);
      process.exitCode = EXIT_ERROR;
      return;
    }
    await scanCommand(bundle.root, { ...options, remote: false, remoteName: bundle.name, remoteSource: bundle.source });
  } finally {
    process.off("SIGINT", interrupted);
    process.off("SIGTERM", interrupted);
    process.off("exit", bundle.cleanup);
    bundle.cleanup();
  }
}
