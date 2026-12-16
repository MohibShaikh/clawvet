import { checkApproval } from "../review.js";
import { existsSync, lstatSync, statSync, realpathSync } from "node:fs";
import { join, basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DATAFLOW_TRUNCATED_TITLE, diffCapabilities, newPermissions, rescore, scanSkill } from "@clawvet/shared";
import type { Capability, Finding, Recommendation } from "@clawvet/shared";
import { describePermission, locateCapabilities } from "../capabilities.js";
import { ledgerDir, ledgerKey, pluginLedgerKey, readEntry, writeEntry } from "../ledger.js";
import { assembleSkill, coverageReason, coverageWarning, type AssemblyResult } from "../assemble.js";
import { assemblePlugin, detectPlugin, pluginCapabilities, splitPluginFindings } from "../plugin.js";
import { applyProfile, type Profile } from "../policy.js";
import { createSemanticJudge, judgmentGap, resolveSemanticConfig, SemanticUnavailableError, type SemanticJudgment } from "../semantic/judge.js";
import { buildEvidence, classifyV2, createJudgeV2, UNINSPECTABLE, type EvidenceItem, type JudgedV2 } from "../semantic/judge2.js";
import { canSettleOffline, createContractJudge, type ContractContext } from "../semantic/contract-judge.js";
import { acceptCoverage, finishScan, startOsv, type PassOptions } from "../passes.js";
import { loadBaselines } from "../suppress.js";

// OpenClaw's security.installPolicy hook. It writes staged install metadata to
// our stdin and reads a single JSON verdict from our stdout, after the source
// is staged and before the install completes. Anything it cannot parse fails
// closed, so this path must emit exactly one JSON object on stdout and put
// every diagnostic on stderr.
//
// Named `gate`, not `policy`. `openclaw policy` is a different thing in the
// same ecosystem: a workspace-config conformance linter a human runs. This is
// an install-time admission gate the host runs. Two commands called policy
// meaning two different things is a trap, and it would also collide with a
// future declarative `clawvet policy` that reads a rules file.
//
// This is the enforcement half of ClawVet. The clawvet skill asks an agent to
// remember to scan; this runs whether or not it remembers.

const PROTOCOL_VERSION = 1;

// Only the fields we use. OpenClaw sends more and may add more.
interface PolicyRequest {
  protocolVersion?: number;
  targetType?: string;
  targetName?: string;
  sourcePath?: string;
  sourcePathKind?: "directory" | "file";
  origin?: { type?: string; slug?: string; version?: string; registry?: string; ownerHandle?: string; packageName?: string };
  // "install" or "update"; an update is checked against what was allowed before.
  request?: { kind?: string; mode?: string };
  // Set when OpenClaw is installing one of the skill's dependencies
  // (metadata.openclaw.install[]): the spec it is about to run.
  skill?: { installId?: string; installSpec?: unknown };
  // Set for every plugin request (dist/install-security-scan.runtime-DfJP8qAt.mjs:463-592).
  plugin?: { contentType?: string; pluginId?: string; packageName?: string };
}

type Decision = "allow" | "warn" | "block";

interface PolicyFinding {
  ruleId: string;
  message: string;
  severity: "info" | "warn" | "critical";
  /** The bundled file the finding is in; `line` is within that file. */
  file?: string;
  evidence?: string;
  line?: number;
}

interface PolicyResponse {
  protocolVersion: number;
  decision: Decision;
  reason?: string;
  findings?: PolicyFinding[];
}

// approve/warn/block is already ClawVet's own vocabulary, so the mapping is
// identity. Kept explicit so a change on either side is a compile error here
// rather than a silently wrong verdict.
const DECISION: Record<Recommendation, Decision> = {
  approve: "allow",
  warn: "warn",
  block: "block",
};

// ClawVet grades severity for a human reading a report; installPolicy grades it
// for a gate. medium and low are advisory either way.
const SEVERITY: Record<Finding["severity"], PolicyFinding["severity"]> = {
  critical: "critical",
  high: "critical",
  medium: "warn",
  low: "info",
};

const REASON_MAX = 1000;

// ClawVet carries two thresholds for two jobs. `recommendation` blocks at 76,
// which is the conservative posture for a report a human reads. The scanner's
// warn line is 26, and that is the threshold the paper validates detection at.
// A hard install gate inherits whichever one it is wired to, so the operator
// picks: default to 76 so ordinary dual-use skills still install, and let a
// stricter deployment lower it. See --block-at.
const DEFAULT_BLOCK_AT = 76;

// OpenClaw blocks a warn whose rendered review (title, target, reason, findings,
// recovery guidance) exceeds 4,000 characters, rather than show part of it. Keep
// the reason and findings well inside that, so a warn stays a warn the operator
// can approve. The rest of the detail is one `clawvet scan` away.
const NOTICE_BUDGET = 2800;
export function fitNotice(res: PolicyResponse): PolicyResponse {
  const reason = res.reason?.slice(0, 600);
  let used = reason?.length ?? 0;
  const findings: PolicyFinding[] = [];
  for (const finding of res.findings ?? []) {
    const size = finding.ruleId.length + finding.message.length + (finding.evidence?.length ?? 0) + (finding.file?.length ?? 0) + 24;
    if (findings.length === 10 || used + size > NOTICE_BUDGET) break;
    findings.push(finding);
    used += size;
  }
  return { ...res, ...(reason !== undefined ? { reason } : {}), ...(res.findings ? { findings } : {}) };
}

function emit(res: PolicyResponse): never {
  process.stdout.write(JSON.stringify(fitNotice(res)) + "\n");
  process.exit(0);
}

// A scanner that cannot read the target has not cleared it. Block with a
// reason the user can act on, rather than exiting non-zero and leaving them
// with a bare install failure.
function blockWith(reason: string): never {
  emit({
    protocolVersion: PROTOCOL_VERSION,
    decision: "block",
    reason: reason.slice(0, REASON_MAX),
  });
}

// Install metadata is a few hundred bytes. Bound both size and time, so a host
// that never closes stdin still gets a verdict before its own timeout.
const STDIN_MAX = 1024 * 1024;
const STDIN_DEADLINE_MS = 5000;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  const deadline = setTimeout(() => blockWith("ClawVet gate timed out waiting for install metadata on stdin."), STDIN_DEADLINE_MS);
  try {
    for await (const chunk of process.stdin) {
      size += (chunk as Buffer).length;
      if (size > STDIN_MAX) blockWith("ClawVet gate received install metadata larger than 1 MiB.");
      chunks.push(chunk as Buffer);
    }
  } finally { clearTimeout(deadline); }
  return Buffer.concat(chunks).toString("utf-8");
}

function summarize(
  name: string,
  grade: string,
  score: number,
  findings: Finding[]
): string {
  const worst = findings
    .filter((f) => f.severity === "critical" || f.severity === "high")
    .slice(0, 3)
    .map((f) => f.title);
  const head = `ClawVet graded "${name}" ${grade} (risk ${score}/100).`;
  return worst.length ? `${head} ${worst.join("; ")}.` : head;
}

export interface GateOptions {
  blockAt?: number;
  printConfig?: boolean;
  approval?: string;
  strict?: boolean;
  semantic?: boolean;
  semanticRuns?: number;
  semanticTimeoutMs?: number;
  semanticCache?: boolean;
  semanticOnError?: "warn" | "ignore";
  /** Operator-owned baseline file, or a directory of them. Never inside a skill. */
  baseline?: string;
  /** Opt-in OSV.dev lookup of pinned dependencies. The gate is offline otherwise. */
  osv?: boolean;
  osvCache?: boolean;
  /**
   * Compare an update with what the installed version was allowed to do, and
   * ask when it can do more. On by default; `--no-update-check` turns it off.
   */
  updateCheck?: boolean;
  /** Where the record of allowed installs lives (tests). Defaults to the user's state dir. */
  ledgerDir?: string;
}

// From the gate's start to a plugin verdict, inside OpenClaw's 10 s default
// timeout with room for process start (measured at about 0.1 s from dist) and output.
export const PLUGIN_TIME_BUDGET_MS = 8500;

// The judge must answer inside the host's install timeout, with room left for
// assembly and the static passes.
export const DEFAULT_SEMANTIC_TIMEOUT_MS = 8000;

/**
 * An optional LLM judge for evaluateSkill. `unavailable` is set instead of
 * `analyze` when it could not be configured, so the onError policy applies to a
 * missing key the same way it applies to an outage.
 */
export interface SemanticGate {
  judge?: (content: string, timeoutMs?: number) => Promise<SemanticJudgment>;
  /** The v2 or two-stage contract judge, which decides the class from the skill and ClawVet's evidence. */
  judgeV2?: (content: string, evidence: EvidenceItem[], timeoutMs?: number, context?: ContractContext) => Promise<JudgedV2>;
  /** Stage C offline fast-path: settle unambiguous benign/malicious skills without calling an LLM. */
  cascade?: boolean;
  /** Milliseconds left for the judge, from the gate's absolute deadline. */
  timeoutMs?: number;
  unavailable?: string;
  onError: "warn" | "ignore";
}

export function semanticGate(
  options: Pick<GateOptions, "semanticRuns" | "semanticTimeoutMs" | "semanticCache" | "semanticOnError">,
  timeoutMs = options.semanticTimeoutMs ?? DEFAULT_SEMANTIC_TIMEOUT_MS,
): SemanticGate {
  const onError = options.semanticOnError ?? "warn";
  try {
    const config = resolveSemanticConfig(process.env, {
      timeoutMs: options.semanticTimeoutMs ?? DEFAULT_SEMANTIC_TIMEOUT_MS,
      runs: options.semanticRuns ?? 1,
      cache: options.semanticCache ?? false,
    });
    const judgeV2 = config.mode === "contract" ? createContractJudge(config) : createJudgeV2(config);
    return { judge: createSemanticJudge(config), judgeV2, cascade: config.cascade ?? false, timeoutMs, onError };
  } catch (err) {
    return { unavailable: err instanceof Error ? err.message : "semantic judge unavailable", onError };
  }
}

// The host timeout --print-config writes for a semantic gate: the judge's own
// budget plus room for stdin, assembly, the static passes and process start.
export function semanticHostTimeout(semanticTimeoutMs: number): number {
  return Math.max(10000, semanticTimeoutMs + 4000);
}
// What the gate keeps back from the host timeout for everything after the judge.
const SEMANTIC_RESERVE_MS = 1500;

/**
 * Walk each resolved executable path and all of its ancestor directories up to
 * `/` on POSIX systems, returning every path that is group- or world-writable
 * (`mode & 0o022`). OpenClaw rejects installPolicy hooks when any of these are
 * writable by other users or groups.
 */
export function checkExecutablePermissions(paths: string[]): string[] {
  if (process.platform === "win32") return [];
  const seen = new Set<string>();
  const writable: string[] = [];
  for (const input of paths) {
    let cur = resolve(input);
    for (;;) {
      if (seen.has(cur)) break;
      seen.add(cur);
      try {
        if ((statSync(cur).mode & 0o022) !== 0) writable.push(cur);
      } catch { break; }
      const parent = dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  return writable;
}

// OpenClaw requires the policy command and any interpreter script argument to
// be "direct regular files with trusted ownership, restricted permissions, and
// verifiable parent directories. Symlinks and insecure paths are rejected."
// `npm i -g clawvet` puts a symlink in bin/, so pointing installPolicy at
// `which clawvet` fails. Resolve through to the real file and invoke it via
// node explicitly, so both the command and the script argument are regular
// files.
export interface BuiltGateConfig {
  config: {
    security: {
      installPolicy: {
        enabled: true;
        targets: ["skill", "plugin"] | ["skill"];
        exec: {
          source: "exec";
          command: string;
          args: string[];
          timeoutMs: number;
          passEnv?: string[];
        };
      };
    };
  };
  command: string;
  self: string;
  writable: string[];
}

export function buildGateConfig(blockAt = DEFAULT_BLOCK_AT, options: GateOptions = {}): BuiltGateConfig {
  const { approval, strict } = options;
  const self = realpathSync(fileURLToPath(import.meta.url));
  const command = realpathSync(process.execPath);
  const args: string[] = [self, "gate"];
  if (blockAt !== DEFAULT_BLOCK_AT) args.push("--block-at", String(blockAt));
  if (approval) args.push("--approval", resolve(approval));
  if (strict) args.push("--strict");
  if (options.updateCheck === false) args.push("--no-update-check");
  const semanticTimeout = options.semanticTimeoutMs ?? DEFAULT_SEMANTIC_TIMEOUT_MS;
  const passEnv = [
    ...(options.semantic ? ["CLAWVET_LLM_PROVIDER", "CLAWVET_LLM_MODEL", "CLAWVET_LLM_BASE_URL", "CLAWVET_LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"] : []),
    // The caches live under the user's cache directory.
    ...(options.semanticCache || options.osvCache ? ["HOME", "XDG_CACHE_HOME"] : []),
  ];
  if (options.baseline) args.push("--baseline", resolve(options.baseline));
  if (options.osv) args.push("--osv", ...(options.osvCache ? ["--osv-cache"] : []));
  if (options.semantic) {
    // The key is read from the gateway's environment, never written here.
    args.push("--semantic");
    if (options.semanticRuns && options.semanticRuns !== 1) args.push("--semantic-runs", String(options.semanticRuns));
    if (options.semanticTimeoutMs) args.push("--semantic-timeout", String(semanticTimeout));
    if (options.semanticCache) args.push("--semantic-cache");
    if (options.semanticOnError === "ignore") args.push("--semantic-on-error", "ignore");
  }
  const config: BuiltGateConfig["config"] = {
    security: {
      installPolicy: {
        enabled: true,
        // Skills, and plugins: a plugin's own code, manifests, hooks and
        // embedded skills are scanned (see gatePlugin). --approval binds an
        // approval to a skill's SKILL.md, and no plugin can carry one, so that
        // mode stays skill-only rather than block every plugin.
        targets: approval ? ["skill"] : ["skill", "plugin"],
        exec: {
          // OpenClaw requires exec.source == "exec"; omit it and config
          // validation rejects the block as-is.
          source: "exec",
          command,
          args,
          // The judge's own deadline plus room for assembly and the static
          // passes, so the host never kills a gate that is about to answer.
          timeoutMs: options.semantic ? semanticHostTimeout(semanticTimeout) : 10000,
          // OpenClaw starts the policy with an empty environment and copies only
          // the names listed here, so the judge's key must be named or the gate
          // never sees it. Values stay in the gateway's environment.
          ...(passEnv.length ? { passEnv } : {}),
          // The OSV lookup runs alongside the scan with its own 3 s deadline, so
          // it fits inside either budget.
        },
      },
    },
  };
  return { config, command, self, writable: checkExecutablePermissions([command, self]) };
}

function printConfig(blockAt: number, options: GateOptions): void {
  const { config, writable } = buildGateConfig(blockAt, options);
  process.stdout.write(JSON.stringify(config, null, 2) + "\n");
  // Preflight diagnostics go strictly to stderr so stdout stays pasteable JSON.
  if (writable.length > 0) {
    const quoted = writable.map((p) => `'${p.replace(/'/g, "'\\''")}'`).join(" ");
    process.stderr.write(
      `Warning: OpenClaw rejects installPolicy hooks when the binary, script, or any parent directory is group- or world-writable.\n` +
      `Writable path(s) detected:\n${writable.map((p) => `  ${p}`).join("\n")}\n` +
      `Fix with: chmod go-w ${quoted}\n`
    );
  }
  if (options.semantic) {
    try {
      resolveSemanticConfig(process.env, {
        timeoutMs: options.semanticTimeoutMs ?? DEFAULT_SEMANTIC_TIMEOUT_MS,
        runs: options.semanticRuns,
      });
    }
    catch (err) {
      process.stderr.write(
        `Note: --semantic requires an LLM API key in the gateway environment (${err instanceof Error ? err.message : "not configured"}). Ensure one of the passEnv variables is set where OpenClaw runs.\n`
      );
    }
  }
}

export async function gateCommand(options: GateOptions = {}): Promise<void> {
  // One absolute deadline from entry. A slow stdin shrinks the judge's share
  // instead of pushing the verdict past the host's timeout.
  const startedAt = Date.now();
  const blockAt = Number.isFinite(options.blockAt)
    ? (options.blockAt as number)
    : DEFAULT_BLOCK_AT;

  if (options.printConfig) {
    printConfig(blockAt, options);
    return;
  }
  let req: PolicyRequest;
  try {
    const raw = await readStdin();
    if (!raw.trim()) blockWith("ClawVet gate received no install metadata on stdin.");
    req = JSON.parse(raw) as PolicyRequest;
  } catch {
    blockWith("ClawVet gate could not parse the install metadata on stdin.");
  }
  // `null` parses fine but has no properties, so reading one crashed the gate
  // with nothing on stdout. Answer every non-object with a verdict instead.
  if (typeof req !== "object" || req === null || Array.isArray(req)) {
    blockWith("ClawVet gate received install metadata that is not a JSON object.");
  }

  // Host fields are untrusted: an object with a hostile toString must not reach
  // a template string, and anything unexpected below must still get a verdict.
  if ((req.protocolVersion !== undefined && typeof req.protocolVersion !== "number") ||
      (req.sourcePath !== undefined && typeof req.sourcePath !== "string") ||
      (req.targetType !== undefined && typeof req.targetType !== "string") ||
      (req.targetName !== undefined && typeof req.targetName !== "string") ||
      (req.plugin !== undefined && (typeof req.plugin !== "object" || req.plugin === null || Array.isArray(req.plugin) ||
        (req.plugin.contentType !== undefined && typeof req.plugin.contentType !== "string"))) ||
      (req.origin !== undefined && (typeof req.origin !== "object" || req.origin === null || Array.isArray(req.origin) ||
        (req.origin.type !== undefined && typeof req.origin.type !== "string")))) {
    blockWith("ClawVet gate received install metadata with fields of the wrong type.");
  }
  try {
    await gateRequest(req, blockAt, options, startedAt);
  } catch (err) {
    blockWith(`ClawVet gate failed: ${err instanceof Error ? err.message : "unknown error"}`);
  }
}

async function gateRequest(req: PolicyRequest, blockAt: number, options: GateOptions, startedAt = Date.now()): Promise<void> {
  if (req.protocolVersion !== undefined && req.protocolVersion !== PROTOCOL_VERSION) {
    blockWith(
      `ClawVet gate speaks protocol ${PROTOCOL_VERSION}, host sent ${req.protocolVersion}. Upgrade clawvet.`
    );
  }

  const sourcePath = req.sourcePath;
  if (!sourcePath || !existsSync(sourcePath)) {
    blockWith(`ClawVet gate could not read the staged source at ${sourcePath ?? "(none)"}.`);
  }

  // The staged source must be the staged source, not a link to somewhere else.
  if (lstatSync(sourcePath).isSymbolicLink()) {
    blockWith("ClawVet gate refuses a staged source that is a symlink.");
  }
  if (req.targetType === "plugin") return gatePlugin(req, sourcePath, blockAt, options, startedAt);
  let skillFile = sourcePath;
  let skillDir: string | undefined;
  if (statSync(sourcePath).isDirectory()) {
    skillDir = sourcePath;
    skillFile = join(sourcePath, "SKILL.md");
  }

  if (!existsSync(skillFile) || statSync(skillFile).isDirectory()) {
    // A skill with no instruction layer is either not a skill or installs its
    // payload without saying what it does. Block so the gap cannot be leaned on.
    blockWith(
      "ClawVet gate found no SKILL.md in the staged skill. A skill install must stage a SKILL.md to scan."
    );
  }

  if (options.approval) {
    try { await checkApproval(skillFile, options.approval, blockAt); }
    catch (err) { blockWith(`ClawVet approval required: ${err instanceof Error ? err.message : "invalid approval"}`); }
  }

  const root = skillDir || dirname(skillFile);
  let passes: PassOptions = { skillRoot: root };
  if (options.baseline) {
    // A baseline the operator configured and the gate cannot read is a
    // misconfiguration, not a pass: block and say why.
    try { passes.baseline = loadBaselines(options.baseline, { skillRoot: root }); }
    catch (err) { blockWith(`ClawVet baseline unusable: ${err instanceof Error ? err.message : "invalid baseline"}`); }
  }
  if (options.osv) passes = { ...passes, osv: { cache: options.osvCache } };
  const evaluation = await evaluateSkill(root, {
    blockAt,
    profile: options.strict ? "strict" : "default",
    entryFile: basename(skillFile),
    skillName: req.targetName || req.origin?.slug || basename(dirname(skillFile)),
    semantic: options.semantic ? semanticGate(options, Math.min(
      options.semanticTimeoutMs ?? DEFAULT_SEMANTIC_TIMEOUT_MS,
      startedAt + semanticHostTimeout(options.semanticTimeoutMs ?? DEFAULT_SEMANTIC_TIMEOUT_MS) - SEMANTIC_RESERVE_MS - Date.now(),
    )) : undefined,
    passes,
  });
  emit(withUpdateCheck(dependencyVerdict(evaluation.response, req.skill?.installSpec), req, evaluation.capabilities, options));
}

// What OpenClaw sends for a plugin, and what the gate does with each
// (openclaw 2026.11.6, dist/install-security-scan.runtime-DfJP8qAt.mjs):
// - an unpacked package, bundle, or git checkout (origin plugin-package,
//   plugin-bundle, plugin-git; :463-505, :580-592): scanned.
// - the npm preflight (origin plugin-npm, sourcePathKind "file"; :561-579): the
//   file is the resolved npm metadata or the packed tarball, before anything is
//   unpacked. Every caller goes on to `npm install --ignore-scripts` into a
//   staging root and then sends the unpacked package before it commits
//   (dist/install-DP0C0UDZ.mjs:241-262 then :530-543 and :95-118), so it is
//   allowed here and the package is judged in that second request.
// - the dependency tree (contentType "dependency-tree"; :516-560): node_modules
//   after the install. Third-party dependencies are out of scope, as in
//   ClawScan; installed with --ignore-scripts none of them ran, and the
//   plugin's own code was scanned in the request before (install-DP0C0UDZ.mjs:
//   165-200, 1209-1228 call it only after validatePackagePluginInstallSource).
//   Allowed with a note.
// Any other plugin shape fails closed.
async function gatePlugin(req: PolicyRequest, sourcePath: string, blockAt: number, options: GateOptions, startedAt: number): Promise<void> {
  const plugin = req.plugin ?? {};
  const name = req.targetName || plugin.pluginId || plugin.packageName || basename(sourcePath);
  if (!statSync(sourcePath).isDirectory()) {
    if (req.origin?.type === "plugin-npm" && (plugin.contentType ?? "package") === "package") {
      process.stderr.write(`clawvet: allowing the npm preflight for plugin "${name}"; OpenClaw stages the unpacked package next and ClawVet scans it before the install commits.\n`);
      emit({ protocolVersion: PROTOCOL_VERSION, decision: "allow" });
    }
    blockWith("ClawVet gate cannot inspect a plugin staged as a single file. Install it from npm, a directory, or an archive OpenClaw unpacks.");
  }
  if (plugin.contentType === "dependency-tree" || req.origin?.type === "plugin-dependency-tree") {
    process.stderr.write(`clawvet: allowing the dependency tree of plugin "${name}"; third-party dependencies are out of scope, installed with --ignore-scripts, and the plugin's own code was scanned before.\n`);
    emit({ protocolVersion: PROTOCOL_VERSION, decision: "allow" });
  }
  if (plugin.contentType !== undefined && plugin.contentType !== "package" && plugin.contentType !== "bundle") {
    blockWith(`ClawVet gate does not know plugin content type "${plugin.contentType.slice(0, 40)}". Upgrade clawvet.`);
  }
  if (options.approval) {
    blockWith("ClawVet approvals cover skills only, so a plugin cannot be approved under --approval. Remove \"plugin\" from installPolicy.targets or run the gate without --approval.");
  }
  if (!detectPlugin(sourcePath)) {
    blockWith("ClawVet gate found no plugin manifest (package.json with openclaw.extensions, openclaw.plugin.json, or a bundle plugin.json) in the staged plugin.");
  }
  if (options.semantic) process.stderr.write("clawvet: the semantic judge reads skills; this plugin gets the static checks only.\n");
  let passes: PassOptions = { skillRoot: sourcePath };
  if (options.baseline) {
    try { passes.baseline = loadBaselines(options.baseline, { skillRoot: sourcePath }); }
    catch (err) { blockWith(`ClawVet baseline unusable: ${err instanceof Error ? err.message : "invalid baseline"}`); }
  }
  if (options.osv) passes = { ...passes, osv: { cache: options.osvCache } };
  const evaluation = await evaluateSkill(sourcePath, {
    blockAt,
    target: "plugin",
    deadline: startedAt + PLUGIN_TIME_BUDGET_MS,
    profile: options.strict ? "strict" : "default",
    skillName: name,
    passes,
  });
  emit(withUpdateCheck(evaluation.response, req, evaluation.capabilities, options));
}

/**
 * The rug-pull check. A skill that was clean when it was installed can turn in
 * a later version, and a score alone misses that when the update changed only a
 * few lines. The gate remembers what each allowed install could do; an update
 * that can do more asks the user, naming the new permissions. It never turns a
 * block or a warn into an allow, and a missing or unreadable record changes
 * nothing. Under --strict every new site asks, not only risky ones.
 */
export function withUpdateCheck(response: PolicyResponse, req: PolicyRequest, capabilities: Capability[] | undefined, options: GateOptions): PolicyResponse {
  if (options.updateCheck === false || !capabilities) return response;
  const isPlugin = req.targetType === "plugin";
  // A git checkout is scanned again once its dependencies are installed, with
  // the plugin id from its manifest; that request is the one compared.
  if (isPlugin && req.origin?.type === "plugin-git") return response;
  const dir = options.ledgerDir ?? ledgerDir();
  const key = isPlugin ? pluginLedgerKey(req.plugin, req.origin) : ledgerKey(req.origin, req.targetName);
  if (!dir || !key) return response;
  const previous = readEntry(dir, key);
  let result = response;
  if (previous) {
    const asks = newPermissions(diffCapabilities(previous.capabilities as Capability[], capabilities), options.strict ? "all" : "quiet", { owner: req.origin?.ownerHandle });
    if (asks.length) {
      const name = req.targetName || req.origin?.slug || req.plugin?.pluginId || (isPlugin ? "This plugin" : "This skill");
      const versions = previous.version && req.origin?.version && previous.version !== req.origin.version ? ` ${previous.version} -> ${req.origin.version}` : "";
      const list = asks.slice(0, 4).map(describePermission).join("; ") + (asks.length > 4 ? `; +${asks.length - 4} more` : "");
      const line = `${name}${versions} can do more than the installed version: ${list}. Approve only if you expected this.`;
      const findings: PolicyFinding[] = asks.slice(0, 10).map((c) => ({
        ruleId: "new-permission", severity: "warn", message: `New permission: ${describePermission(c)}`.slice(0, 200),
        ...(c.file ? { file: c.file } : {}), ...(c.line ? { line: c.line } : {}),
      }));
      result = {
        ...response,
        decision: response.decision === "allow" ? "warn" : response.decision,
        reason: (response.reason ? `${line} ${response.reason}` : line).slice(0, REASON_MAX),
        findings: [...findings, ...(response.findings ?? [])].slice(0, 20),
      };
    }
  }
  // Only an allow is recorded: an install the user had to approve, or one that
  // was blocked, says nothing about what the next version may do quietly.
  if (result.decision === "allow" && !writeEntry(dir, {
    key, version: req.origin?.version, capabilities: capabilities.map(({ kind, value }) => ({ kind, value })), recordedAt: new Date().toISOString(),
  })) process.stderr.write(`clawvet: could not record this install under ${dir}; the next update will not be compared with it.\n`);
  return result;
}

// A dependency install of kind "download" puts a file from the network on the
// host, outside anything the gate read. Pinned by sha256, OpenClaw verifies it;
// unpinned, the bytes are whatever the URL serves that day; over plain http,
// anyone on the path chooses them. Other installer kinds go through a package
// manager and keep the skill's own verdict. An unrecognised shape changes nothing.
export function dependencyVerdict(response: PolicyResponse, spec: unknown): PolicyResponse {
  if (!spec || typeof spec !== "object" || (spec as { kind?: unknown }).kind !== "download" || response.decision === "block") return response;
  const { url, sha256 } = spec as { url?: unknown; sha256?: unknown };
  const where = typeof url === "string" ? url.slice(0, 200) : "an unknown URL";
  if (typeof url !== "string" || !/^https:\/\//i.test(url)) {
    return { ...response, decision: "block", reason: `ClawVet blocks a dependency download that is not over https: ${where}` };
  }
  if (typeof sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(sha256)) {
    const depNote = `Dependency download from ${where} is not pinned by sha256; review it, or add sha256 to the skill's install spec.`;
    const reason = response.decision === "warn" && response.reason
      ? `${response.reason} ${depNote}`.slice(0, REASON_MAX)
      : depNote;
    return { ...response, decision: "warn", reason };
  }
  return response;
}

export interface Evaluation {
  response: PolicyResponse;
  /** What the scanned code can do, with file-relative lines. Absent when the scan did not run. */
  capabilities?: Capability[];
  // Present when assembly ran. Benchmarks read it instead of the reason text,
  // which is truncated for the host.
  coverage?: AssemblyResult["coverage"];
  content?: string;
}

const PLUGIN_DATAFLOW_BUDGET_MS = 2000;

function withDataflowTruncationGap(result: { findings: Finding[] }, assembly: AssemblyResult): AssemblyResult {
  const truncated = result.findings.find((f) => f.analysisPass === "dataflow" && f.title === DATAFLOW_TRUNCATED_TITLE);
  if (!truncated || assembly.coverage.warnings.some((w) => w.rule === "dataflow-truncated")) return assembly;
  return {
    ...assembly,
    coverage: {
      ...assembly.coverage,
      warnings: [
        ...assembly.coverage.warnings,
        {
          path: truncated.evidence ?? "(bundle)",
          rule: "dataflow-truncated",
          reason: truncated.description,
          ...(truncated.lineNumber ? { line: truncated.lineNumber } : {}),
        },
      ],
    },
  };
}

/**
 * The gate's verdict for a staged skill folder, without stdin or exit. Never
 * throws: a scanner failure is a block, as on the command line.
 */
export async function evaluateSkill(
  skillDir: string,
  options: {
    blockAt?: number; entryFile?: string; skillName?: string; profile?: Profile; semantic?: SemanticGate; passes?: PassOptions;
    target?: "skill" | "plugin";
    /** Epoch ms by which a plugin verdict must be ready; a scan predicted to overrun it blocks instead. */
    deadline?: number;
    /** Optional override for the Tree-sitter dataflow time budget in ms. */
    dataflowBudgetMs?: number;
  } = {},
): Promise<Evaluation> {
  const plugin = options.target === "plugin";
  const blockAt = options.blockAt ?? DEFAULT_BLOCK_AT;
  const block = (reason: string, assembly?: AssemblyResult): Evaluation => ({
    response: { protocolVersion: PROTOCOL_VERSION, decision: "block", reason: reason.slice(0, REASON_MAX) },
    ...(assembly ? { coverage: assembly.coverage, content: assembly.content } : {}),
  });
  let result: Awaited<ReturnType<typeof scanSkill>> | undefined;
  let assembly: AssemblyResult;
  let ask: AssemblyResult["coverage"]["issues"] = [];
  let semanticFailure: string | undefined;
  let judgment: SemanticJudgment | undefined;
  try {
    if (lstatSync(skillDir).isSymbolicLink()) return block("ClawVet gate refuses a staged source that is a symlink.");
    const assembling = Date.now();
    assembly = plugin ? assemblePlugin(skillDir) : assembleSkill(skillDir, undefined, options.entryFile ?? "SKILL.md");
    // The scan takes up to about 2.6 times as long as assembly (measured on
    // published plugins); on a machine slow enough to overrun the host timeout,
    // answer with a reason rather than be killed mid-scan.
    const now = Date.now();
    if (options.deadline !== undefined && now + 3 * (now - assembling) > options.deadline) {
      return block("ClawVet could not inspect this plugin within the install timeout. Run `clawvet scan` on the plugin directory for the full result.", assembly);
    }
    const passes = options.passes ?? {};
    assembly = acceptCoverage(assembly, passes).assembly;
    const coverage = applyProfile(assembly.coverage, options.profile);
    // With the v2 judge, coverage gaps are evidence it weighs, not an early
    // block; what ClawVet could not read at all still blocks inside classifyV2.
    if (options.semantic?.judgeV2 && options.profile !== "strict") {
      return await evaluateWithJudge(skillDir, assembly, coverage, options, blockAt);
    }
    if (coverage.block.length) return block(coverageReason(coverage.block), assembly);
    ask = coverage.ask;
    // Coverage has already blocked what cannot be read, so the judge only sees
    // skills that would otherwise install. It adds findings; it never removes one.
    // The network passes start first so their waits overlap the static scan.
    const osv = startOsv(assembly.content, assembly.coverage.files, passes.osv);
    const semantic = options.semantic;
    const judging = semantic?.judge ? semantic.judge(assembly.content, semantic.timeoutMs) : undefined;
    judging?.catch(() => {}); // Settled below; never an unhandled rejection meanwhile.
    const dataflowBudgetMs = options.dataflowBudgetMs ?? (plugin ? PLUGIN_DATAFLOW_BUDGET_MS : undefined);
    result = await scanSkill(assembly.content, { skillName: options.skillName ?? basename(skillDir), files: assembly.coverage.files,
      ...(dataflowBudgetMs !== undefined ? { dataflowBudgetMs } : {}),
      // A plugin is one large scan per process; hashing it for a cache costs seconds.
      ...(plugin ? { skipCache: true } : {}) });
    if (judging) {
      try {
        judgment = await judging;
        semanticFailure = judgmentGap(judgment);
        if (judgment.findings.length) result = rescore(result, [...result.findings, ...judgment.findings]);
      } catch (err) {
        if (!(err instanceof SemanticUnavailableError)) throw err;
        semanticFailure = err.message;
      }
    } else if (semantic?.unavailable) semanticFailure = semantic.unavailable;
    const finished = await finishScan(result, assembly, osv, passes);
    result = finished.result;
    if (finished.osvErrors.length) process.stderr.write(`clawvet: OSV lookup incomplete: ${finished.osvErrors.join("; ")}\n`);
    assembly = withDataflowTruncationGap(result, assembly);
    const postCoverage = applyProfile(assembly.coverage, options.profile);
    if (postCoverage.block.length) return block(coverageReason(postCoverage.block), assembly);
    ask = postCoverage.ask;
  } catch (err) {
    return block(`ClawVet gate failed to scan the staged ${plugin ? "plugin" : "skill"}: ${err instanceof Error ? err.message : "unknown error"}`);
  }
  // A plugin is decided on the findings that mean something in plugin code;
  // the rest are passed on as info (see splitPluginFindings).
  let advisory: PolicyFinding[] = [];
  if (plugin) {
    const split = splitPluginFindings(result.findings, assembly.coverage.files);
    advisory = policyFindings(split.advisory, assembly).map((f) => ({ ...f, severity: "info" as const }));
    result = rescore(result, split.decisive);
  }
  const located = locateCapabilities(plugin && result.capabilities ? [...result.capabilities, ...pluginCapabilities(assembly)] : result.capabilities, assembly.coverage.files);
  const evaluated = { coverage: assembly.coverage, content: assembly.content, capabilities: located };

  // A disqualifying indicator is a verdict on its own, independent of score.
  const disqualified = result.findings.some((f) => f.disqualifying);
  // A grounded non-benign judgment is never an allow, whatever its findings
  // score: a "malicious" with one high finding scores under the warn line.
  const judged = judgment && !semanticFailure && judgment.verdict !== "benign";
  const decision: Decision =
    disqualified || result.riskScore >= blockAt
      ? "block"
      : DECISION[result.recommendation ?? "warn"] === "allow" && !judged
        ? "allow"
        : "warn";
  // Bounded, so the one JSON line on stdout stays small whatever a provider or
  // a skill put in a finding.
  // Lines are positions in the assembled bundle; the operator needs the file and
  // the line inside it. Most severe first, so the notice budget keeps those.
  const findings = [...policyFindings(result.findings, assembly), ...advisory].slice(0, 20);

  if (decision === "allow") {
    // The operator asked for a semantic check and did not get one. Under "warn"
    // that is not a pass: the install waits for them rather than going through
    // on the static verdict alone.
    if (semanticFailure && options.semantic?.onError === "warn") {
      return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: "warn", reason: `Semantic check unavailable: ${semanticFailure} Static checks found nothing to block.`.slice(0, REASON_MAX), findings } };
    }
    if (semanticFailure) process.stderr.write(`clawvet: semantic check unavailable, using static verdict: ${semanticFailure}\n`);
    // A reviewable gap is not an uninspectable payload, but nothing here has
    // resolved it. Under the profiles that ask, the operator decides.
    if (ask.length) {
      return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: "warn", reason: coverageWarning(ask), findings } };
    }
    return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision, findings } };
  }

  return {
    ...evaluated,
    response: {
      protocolVersion: PROTOCOL_VERSION,
      decision,
      reason: ((judged ? `Semantic judge: ${judgment!.verdict} (confidence ${judgment!.confidence.toFixed(2)}). ` : "") +
        summarize(result.skillName, result.riskGrade, result.riskScore, result.findings)).slice(0, REASON_MAX),
      findings,
    },
  };
}

// Lines are positions in the assembled bundle; the operator needs the file and
// the line inside it. Most severe first, so the notice budget keeps those.
function policyFindings(all: Finding[], assembly: AssemblyResult): PolicyFinding[] {
  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  const locate = (line: number) => assembly.coverage.files.find((f) => line >= f.startLine && line <= f.endLine);
  return [...all].sort((a, b) => rank[a.severity] - rank[b.severity]).slice(0, 20).map((f) => {
    const file = f.lineNumber ? locate(f.lineNumber) : undefined;
    return {
      ruleId: f.id ?? f.category,
      // String(): a finding built from parsed YAML can carry a non-string value.
      message: String(f.description || f.title).slice(0, 200),
      severity: SEVERITY[f.severity],
      ...(file ? { file: file.path } : {}),
      ...(f.evidence ? { evidence: String(f.evidence).slice(0, 120) } : {}),
      ...(f.lineNumber ? { line: file ? f.lineNumber - file.startLine + 1 : f.lineNumber } : {}),
    };
  });
}

/**
 * The gate with the v2 judge: the static passes produce evidence, the judge
 * decides the class, and classifyV2 maps it to an action with the floors that
 * no judgment can lower (unreadable content blocks; code fetched at run time
 * asks). If the judge is unavailable the static decision stands, and under
 * --semantic-on-error warn an allow becomes a warn.
 */
async function evaluateWithJudge(
  skillDir: string, assembly: AssemblyResult, coverage: ReturnType<typeof applyProfile>,
  options: { blockAt?: number; skillName?: string; profile?: Profile; semantic?: SemanticGate; passes?: PassOptions; dataflowBudgetMs?: number; target?: "skill" | "plugin" }, blockAt: number,
): Promise<Evaluation> {
  const semantic = options.semantic!;
  const passes = options.passes ?? {};
  const plugin = options.target === "plugin";
  const osv = startOsv(assembly.content, assembly.coverage.files, passes.osv);
  const dataflowBudgetMs = options.dataflowBudgetMs ?? (plugin ? PLUGIN_DATAFLOW_BUDGET_MS : undefined);
  let result = await scanSkill(assembly.content, {
    skillName: options.skillName ?? basename(skillDir),
    files: assembly.coverage.files,
    ...(dataflowBudgetMs !== undefined ? { dataflowBudgetMs } : {}),
  });
  // Finish OSV and baseline suppression before building judge evidence (matching
  // scan.ts) so OSV findings enter the judge packet and baselined findings do not.
  const finished = await finishScan(result, assembly, osv, passes);
  result = finished.result;
  if (finished.osvErrors.length) process.stderr.write(`clawvet: OSV lookup incomplete: ${finished.osvErrors.join("; ")}\n`);
  assembly = withDataflowTruncationGap(result, assembly);
  coverage = applyProfile(assembly.coverage, options.profile);
  const evaluated: Omit<Evaluation, "response"> = { coverage: assembly.coverage, content: assembly.content };
  const gaps = [...assembly.coverage.issues, ...assembly.coverage.warnings];
  const evidence = buildEvidence(result, gaps);
  evaluated.capabilities = locateCapabilities(result.capabilities, assembly.coverage.files);
  const disqualified = result.findings.some((f) => f.disqualifying);
  const staticAction: Decision = coverage.block.length || disqualified || result.riskScore >= blockAt ? "block"
    : DECISION[result.recommendation ?? "warn"] === "allow" && !coverage.ask.length ? "allow" : "warn";
  const findingsBlock = result.riskScore >= blockAt || result.findings.some((f) => f.severity === "critical");
  if (semantic.cascade) {
    const offline = canSettleOffline({ content: assembly.content, result, gaps, staticAction });
    if (offline.settled) {
      const findings = policyFindings(result.findings, assembly);
      if (offline.classified.action === "allow") {
        return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: "allow", findings } };
      }
      const reason = `ClawVet: ${offline.classified.verdict} (${offline.classified.why}).`;
      return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: offline.classified.action, reason: reason.slice(0, REASON_MAX), findings } };
    }
  }
  // A disqualifying indicator or unreadable content blocks whatever the judge
  // says (classifyV2, and every profile blocks UNINSPECTABLE rules), so don't ask it.
  const skipJudge = disqualified || gaps.some((g) => UNINSPECTABLE.has(g.rule));
  const judging = skipJudge ? undefined : semantic.judgeV2!(assembly.content, evidence, semantic.timeoutMs, {
    capabilities: evaluated.capabilities,
    gaps,
    staticAction,
    disqualified,
    findingsBlock,
  });
  judging?.catch(() => {});
  let judged: JudgedV2 | undefined, failure: string | undefined;
  if (judging) {
    try { judged = await judging; }
    catch (err) {
      if (!(err instanceof SemanticUnavailableError)) throw err;
      failure = err.message;
    }
  }
  const c = classifyV2({ judgment: judged?.judgment, truncated: judged?.truncated ?? false, staticAction, disqualified, gaps, evidence, findingsBlock });
  const findings = policyFindings([...result.findings, ...(judged?.judgment.findings ?? [])], assembly);
  if (failure) {
    process.stderr.write(`clawvet: semantic check unavailable, using static verdict: ${failure}\n`);
    if (c.action === "allow" && semantic.onError === "warn") {
      return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: "warn", reason: `Semantic check unavailable: ${failure} Static checks found nothing to block.`.slice(0, REASON_MAX), findings } };
    }
  }
  if (c.action === "allow") return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: "allow", findings } };
  const lead = judged?.judgment.findings.find((f) => f.severity !== "low") ?? judged?.judgment.findings[0];
  const reason = judged
    ? `ClawVet: ${c.verdict} (${c.why}).${lead ? ` ${lead.description}` : ""}`
    : coverage.block.length ? coverageReason(coverage.block) : summarize(result.skillName, result.riskGrade, result.riskScore, result.findings);
  return { ...evaluated, response: { protocolVersion: PROTOCOL_VERSION, decision: c.action, reason: reason.slice(0, REASON_MAX), findings } };
}
