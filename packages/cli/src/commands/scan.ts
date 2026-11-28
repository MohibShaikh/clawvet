import type { BundledFile } from "@clawvet/shared";
import { readFileSync, existsSync, statSync, realpathSync } from "node:fs";
import { resolve, join, basename, dirname, isAbsolute, relative, sep } from "node:path";
import chalk from "chalk";
import { rescore, scanSkill } from "@clawvet/shared";
import { locateCapabilities, printScanResult } from "../output/terminal.js";
import { printJsonResult } from "../output/json.js";
import { printSarifResult } from "../output/sarif.js";
import { assembleSkill, ASSEMBLY_LIMITS, type AssemblyResult } from "../assemble.js";
import { assemblePlugin, detectPlugin, pluginCapabilities, splitPluginFindings } from "../plugin.js";
import { applyCoverage, failsAt, type FailOn } from "../local-scan.js";
import { RULES } from "../policy.js";
import { createSemanticJudge, judgmentGap, resolveSemanticConfig } from "../semantic/judge.js";
import { buildEvidence, classifyV2, createJudgeV2, type JudgedV2 } from "../semantic/judge2.js";
import { acceptCoverage, finishScan, startOsv, type PassOptions } from "../passes.js";
import { createBaseline, loadBaselines, type SuppressedItem } from "../suppress.js";
import { writeDocument } from "../review.js";
import { EXIT_ERROR } from "../exit-codes.js";

export interface ScanOptions {
  format?: "terminal" | "json" | "sarif";
  failOn?: FailOn;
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
  quiet?: boolean;
  strict?: boolean;
}

const SLUG_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/i;

async function readRemoteResponse(res: Response): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > ASSEMBLY_LIMITS.fileBytes) {
        await reader.cancel();
        throw new Error("Remote manifest exceeds the 256 KiB inspection limit");
      }
      chunks.push(chunk.value);
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
  } finally {
    reader.releaseLock();
  }
}

async function fetchRemoteSkill(slug: string): Promise<string> {
  if (!SLUG_PATTERN.test(slug)) {
    throw new Error(
      `Invalid skill name "${slug}". Must be 1-64 chars, alphanumeric + dash/underscore.`
    );
  }

  const encoded = encodeURIComponent(slug);
  // The ClawHub catalog API returns the skill record as JSON, with the full
  // SKILL.md content in `skill.description`. The other sources serve raw
  // markdown. Try the catalog first, then fall back to raw endpoints.
  const sources: Array<{ url: string; json: boolean }> = [
    { url: `https://clawhub.ai/api/v1/skills/${encoded}`, json: true },
    { url: `https://clawhub.ai/api/v1/skills/${encoded}/raw`, json: false },
    {
      url: `https://raw.githubusercontent.com/openclaw/skills/main/${encoded}/SKILL.md`,
      json: false,
    },
  ];

  for (const { url, json } of sources) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
      if (!res.ok) continue;

      const text = await readRemoteResponse(res);
      if (!json) return text;

      const body = JSON.parse(text) as {
        skill?: { description?: string };
      };
      const content = body?.skill?.description;
      if (typeof content === "string" && content.includes("---")) {
        return content;
      }
    } catch {
      // try next
    }
  }

  throw new Error(
    `Could not fetch skill "${slug}" from ClawHub. Check the skill name and try again.`
  );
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
  let judgeV2: ReturnType<typeof createJudgeV2> | undefined;
  if (options.semantic) {
    try {
      const config = resolveSemanticConfig(process.env, {
        timeoutMs: options.semanticTimeoutMs ?? 60_000,
        runs: options.semanticRuns ?? 1,
        cache: options.semanticCache ?? false,
      });
      if (options.strict) judge = createSemanticJudge(config);
      else judgeV2 = createJudgeV2(config);
    } catch (err) {
      console.error(`Semantic analysis unavailable: ${err instanceof Error ? err.message : "invalid configuration"} No scan was performed.`);
      console.error("Set ANTHROPIC_API_KEY, or CLAWVET_LLM_PROVIDER=openai with CLAWVET_LLM_MODEL and CLAWVET_LLM_BASE_URL for an OpenAI-compatible or local model.");
      process.exitCode = EXIT_ERROR;
      return;
    }
  }
  let content: string;
  let assembly: AssemblyResult | undefined;
  let fallbackName: string | undefined;
  // Set only for a local bundle: baselines bind to its files.
  let skillRoot: string | undefined;
  // A directory with no SKILL.md and a plugin manifest is scanned as a plugin.
  let plugin = false;

  if (options.remote) {
    try {
      process.stderr.write(`Fetching "${target}" from ClawHub...\n`);
      content = await fetchRemoteSkill(target);
      fallbackName = target;
      assembly = {
        content,
        coverage: {
          complete: false,
          files: [{ path: "SKILL.md", startLine: 1, endLine: content.split("\n").length }],
          issues: [{ path: target, rule: "remote-manifest", reason: RULES["remote-manifest"].message }],
          warnings: [],
        },
      };
    } catch (err) {
      console.error(
        err instanceof Error ? err.message : "Failed to fetch remote skill"
      );
      process.exit(EXIT_ERROR);
    }
  } else {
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
      console.error(`Error: Cannot find SKILL.md at ${skillFile}`);
      console.error(`Hint: If this is a directory of skills, use 'clawvet audit --dir ${target}' instead.`);
      process.exit(EXIT_ERROR);
    }

    skillRoot = skillDir || dirname(skillFile);
    assembly = plugin ? assemblePlugin(skillRoot, pluginInfo) : assembleSkill(skillRoot, undefined, basename(skillFile));
    content = assembly.content;
    fallbackName = plugin ? pluginInfo?.id ?? basename(skillRoot) : basename(dirname(skillFile));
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
    const targetLower = target.toLowerCase();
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

  // Baselines bind to files in a local bundle; a remote scan has none.
  if ((options.baseline || options.writeBaseline) && !skillRoot) {
    console.error("Baselines need a local skill folder or SKILL.md; --remote has no files to bind to.");
    process.exitCode = EXIT_ERROR;
    return;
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
  try {
    scanned = await scanSkill(content, {
      ignorePatterns: ignorePatterns.length ? ignorePatterns : undefined,
      skillName: fallbackName,
      files: assembly?.coverage.files,
    });
    if (judging) {
      const judgment = await judging;
      const gap = judgmentGap(judgment);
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

  let covered = assembly ? applyCoverage(finished.result, assembly, options.strict ? "strict" : "default") : finished.result;
  if (judgeV2) {
    // The judge weighs the static evidence and decides the recommendation, with
    // the gate's floors. Inspection that was incomplete still fails the scan.
    const gaps = assembly ? [...assembly.coverage.issues, ...assembly.coverage.warnings] : [];
    const evidence = buildEvidence(finished.result, gaps);
    let judged: JudgedV2;
    try { judged = await judgeV2(content, evidence); }
    catch (err) {
      console.error(`Semantic analysis failed: ${err instanceof Error ? err.message : "unknown error"} No result was reported.`);
      process.exitCode = EXIT_ERROR;
      return;
    }
    const toAction = { approve: "allow", warn: "warn", block: "block" } as const;
    const staticAction = toAction[covered.recommendation ?? "warn"];
    const disqualified = finished.result.findings.some((f) => f.disqualifying);
    const findingsBlock = finished.result.riskScore >= 76 || finished.result.findings.some((f) => f.severity === "critical");
    const c = classifyV2({ judgment: judged.judgment, truncated: judged.truncated, staticAction, disqualified, gaps, evidence, findingsBlock });
    console.error(`Semantic judge: ${c.verdict} (${c.why}).`);
    const withFindings = judged.judgment.findings.length ? rescore(covered, [...covered.findings, ...judged.judgment.findings]) : covered;
    covered = { ...withFindings, status: covered.status, recommendation: ({ allow: "approve", warn: "warn", block: "block" } as const)[c.action],
      semantic: { verdict: c.verdict, why: c.why } } as typeof covered;
  }
  // Accepted items stay visible in machine output, so a baseline never hides
  // what it accepted.
  const result = {
    ...covered,
    ...(suppressed.length ? { suppressed } : {}),
    ...(plugin ? { target: "plugin" as const, advisory } : {}),
  };

  if (!options.quiet) {
    if (options.format === "sarif") {
      // Code scanning resolves artifact paths from the repository root, which
      // in CI is the working directory. A skill outside it keeps skill-relative paths.
      const root = skillRoot ? relative(process.cwd(), skillRoot).split(sep).join("/") || "." : undefined;
      printSarifResult(result, { root: root === ".." || root?.startsWith("../") || (root && isAbsolute(root)) ? undefined : root, profile: options.strict ? "strict" : "default" });
    } else if (options.format === "json") {
      printJsonResult({ ...result, capabilities: locateCapabilities(result.capabilities, (result as { coverage?: { files?: BundledFile[] } }).coverage?.files) });
    } else {
      printScanResult(result);
    }
  }

  // Set the code and return rather than exit: process.exit() here cut piped
  // output off at the 64 KiB pipe buffer before Node finished writing it.
  if (result.status === "failed") {
    process.exitCode = 1;
    return;
  }

  const failOn = options.failOn || (options.quiet ? "high" : undefined);
  if (failOn && failsAt(result, failOn)) process.exitCode = 1;
}
