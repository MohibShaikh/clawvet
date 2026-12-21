import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import chalk from "chalk";
import { buildGateConfig, evaluateSkill, type BuiltGateConfig } from "./gate.js";
import { auditCommand } from "./audit.js";
import { scanAuditTarget } from "../audit-scanners.js";
import { sanitizeTerminal } from "../output/terminal.js";
import { readConfigFile, type AuditTarget } from "../skill-dirs.js";

export interface InitOptions {
  dryRun?: boolean;
  yes?: boolean;
  strict?: boolean;
  semantic?: boolean;
  blockAt?: number;
  audit?: boolean;
  fixPermissions?: boolean;
  openclawConfig?: string;
  claudeSettings?: string;
  codexHooks?: string;
  cursorHooks?: string;
  skipOpenclaw?: boolean;
  skipClaude?: boolean;
  skipCodex?: boolean;
  skipCursor?: boolean;
  /** Also add the PreToolUse gate that judges a Write or Edit into a skill folder before it lands. */
  installGate?: boolean;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
}

export interface DetectedTargets {
  openclawConfig?: { path: string; exists: boolean };
  claudeSettings?: { path: string; exists: boolean };
  codexHooks?: { path: string; exists: boolean; configToml: string };
  cursorHooks?: { path: string; exists: boolean };
}

export type InitStatus = "configured" | "unchanged" | "skipped" | "not-detected" | "dry-run" | "manual";

export interface InitSummary {
  dryRun: boolean;
  openclaw: InitStatus;
  claude: InitStatus;
  codex: InitStatus;
  cursor: InitStatus;
  backups: string[];
  writablePaths: string[];
  fixedPermissions: string[];
  failedPermissions: string[];
}

export function detectInitTargets(
  env: NodeJS.ProcessEnv = process.env,
  options: Pick<InitOptions, "openclawConfig" | "claudeSettings" | "codexHooks" | "cursorHooks" | "skipOpenclaw" | "skipClaude" | "skipCodex" | "skipCursor"> = {},
): DetectedTargets {
  const home = env.HOME || env.USERPROFILE || homedir();
  const out: DetectedTargets = {};

  if (!options.skipOpenclaw) {
    if (options.openclawConfig) {
      const p = resolve(options.openclawConfig);
      out.openclawConfig = { path: p, exists: existsSync(p) };
    } else {
      const stateDir = env.OPENCLAW_STATE_DIR ? resolve(env.OPENCLAW_STATE_DIR) : join(home, ".openclaw");
      const openclawJson = join(stateDir, "openclaw.json");
      const legacyConfigJson = join(stateDir, "config.json");
      if (existsSync(openclawJson)) {
        out.openclawConfig = { path: openclawJson, exists: true };
      } else if (existsSync(legacyConfigJson)) {
        out.openclawConfig = { path: legacyConfigJson, exists: true };
      } else if (existsSync(stateDir)) {
        out.openclawConfig = { path: openclawJson, exists: false };
      }
    }
  }

  if (!options.skipClaude) {
    if (options.claudeSettings) {
      const p = resolve(options.claudeSettings);
      out.claudeSettings = { path: p, exists: existsSync(p) };
    } else {
      const claudeDir = env.CLAUDE_CONFIG_DIR ? resolve(env.CLAUDE_CONFIG_DIR) : join(home, ".claude");
      const settingsJson = join(claudeDir, "settings.json");
      if (existsSync(settingsJson)) {
        out.claudeSettings = { path: settingsJson, exists: true };
      } else if (existsSync(claudeDir)) {
        out.claudeSettings = { path: settingsJson, exists: false };
      }
    }
  }

  // Codex user hooks: $CODEX_HOME/hooks.json, ~/.codex when unset
  // (https://learn.chatgpt.com/docs/hooks, "Where hooks live").
  if (!options.skipCodex) {
    const codexDir = env.CODEX_HOME ? resolve(env.CODEX_HOME) : join(home, ".codex");
    const p = options.codexHooks ? resolve(options.codexHooks) : join(codexDir, "hooks.json");
    if (options.codexHooks || existsSync(codexDir)) {
      out.codexHooks = { path: p, exists: existsSync(p), configToml: join(dirname(p), "config.toml") };
    }
  }

  // Cursor user hooks: ~/.cursor/hooks.json (https://cursor.com/docs/agent/hooks).
  if (!options.skipCursor) {
    const p = options.cursorHooks ? resolve(options.cursorHooks) : join(home, ".cursor", "hooks.json");
    if (options.cursorHooks || existsSync(join(home, ".cursor"))) out.cursorHooks = { path: p, exists: existsSync(p) };
  }

  return out;
}

export function patchOpenClawConfig(
  existing: Record<string, unknown>,
  gateConfig: BuiltGateConfig["config"],
): { updated: Record<string, unknown>; changed: boolean } {
  const existingSecurity =
    existing.security && typeof existing.security === "object" && !Array.isArray(existing.security)
      ? (existing.security as Record<string, unknown>)
      : {};
  const nextInstallPolicy = gateConfig.security.installPolicy;
  const prevInstallPolicy = existingSecurity.installPolicy;

  const changed = JSON.stringify(prevInstallPolicy) !== JSON.stringify(nextInstallPolicy);
  const updated: Record<string, unknown> = {
    ...existing,
    security: {
      ...existingSecurity,
      installPolicy: nextInstallPolicy,
    },
  };
  return { updated, changed };
}

function shellQuote(arg: string): string {
  if (/^[A-Za-z0-9_./:@=-]+$/.test(arg)) return arg;
  if (process.platform === "win32") return `"${arg.replace(/"/g, '\\"')}"`;
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export type HookAgent = "claude" | "codex" | "cursor";

export function buildClaudeHookCommand(command: string, self: string, agent: HookAgent = "claude"): string {
  return `${shellQuote(command)} ${shellQuote(self)} claude-hook${agent === "claude" ? "" : ` --agent ${agent}`}`;
}

const CLAWVET_HOOK_MARKER = /\b(?:claude-hook|pretool-hook)\b/;

export function buildPreToolHookCommand(command: string, self: string): string {
  return `${shellQuote(command)} ${shellQuote(self)} pretool-hook`;
}

const hasClawvetCommand = (h: unknown): boolean =>
  Boolean(h && typeof h === "object" && typeof (h as { command?: unknown }).command === "string" && CLAWVET_HOOK_MARKER.test((h as { command: string }).command));

/**
 * Put one ClawVet matcher group under hooks[event], replacing a prior ClawVet
 * group in place and leaving every other group alone. Claude Code and Codex
 * share this shape: event -> [{ matcher, hooks: [{ type, command }] }].
 */
function patchHookGroup(
  existing: Record<string, unknown>,
  event: string,
  desiredEntry: Record<string, unknown>,
): { updated: Record<string, unknown>; changed: boolean } {
  const existingHooks =
    existing.hooks && typeof existing.hooks === "object" && !Array.isArray(existing.hooks)
      ? (existing.hooks as Record<string, unknown>)
      : {};
  const existingList = Array.isArray(existingHooks[event]) ? [...(existingHooks[event] as unknown[])] : [];

  // Replace any prior ClawVet claude-hook entry in-place for idempotency.
  let replaced = false;
  let unchanged = false;
  const nextList = existingList.map((entry) => {
    if (!entry || typeof entry !== "object") return entry;
    const rec = entry as { hooks?: unknown };
    const ours = Array.isArray(rec.hooks) ? rec.hooks.some(hasClawvetCommand) : hasClawvetCommand(entry);
    if (!ours || replaced) return entry;
    replaced = true;
    if (JSON.stringify(entry) === JSON.stringify(desiredEntry)) {
      unchanged = true;
      return entry;
    }
    return desiredEntry;
  });

  if (!replaced) nextList.push(desiredEntry);

  const updated: Record<string, unknown> = {
    ...existing,
    hooks: {
      ...existingHooks,
      [event]: nextList,
    },
  };
  return { updated, changed: !unchanged };
}

export function patchClaudeSettings(
  existing: Record<string, unknown>,
  hookCommand: string,
  preToolCommand?: string,
): { updated: Record<string, unknown>; changed: boolean } {
  const post = patchHookGroup(existing, "PostToolUse", {
    matcher: "Write|Edit|MultiEdit",
    hooks: [{ type: "command", command: hookCommand }],
  });
  if (!preToolCommand) return post;
  // The install gate: judged before the write lands (commands/pretool.ts).
  const pre = patchHookGroup(post.updated, "PreToolUse", {
    // Bash too: a command that writes into a skill folder is asked about.
    matcher: "Write|Edit|MultiEdit|Bash",
    hooks: [{ type: "command", command: preToolCommand }],
  });
  return { updated: pre.updated, changed: post.changed || pre.changed };
}

// Codex fires PostToolUse after apply_patch, and its matcher accepts
// apply_patch, Edit or Write for file edits; the payload still reports
// tool_name "apply_patch" (https://learn.chatgpt.com/docs/hooks, PostToolUse).
export const CODEX_HOOK_EVENT = "PostToolUse";
export const CODEX_HOOK_MATCHER = "apply_patch|Edit|Write";

export function patchCodexHooks(
  existing: Record<string, unknown>,
  hookCommand: string,
): { updated: Record<string, unknown>; changed: boolean } {
  return patchHookGroup(existing, CODEX_HOOK_EVENT, {
    matcher: CODEX_HOOK_MATCHER,
    hooks: [{ type: "command", command: hookCommand, timeout: 30 }],
  });
}

// Cursor fires afterFileEdit after the Agent edits a file, with the absolute
// file_path on stdin (https://cursor.com/docs/agent/hooks, afterFileEdit).
// Its hooks.json is flat: { version: 1, hooks: { event: [{ command }] } }.
export const CURSOR_HOOK_EVENT = "afterFileEdit";

export function patchCursorHooks(
  existing: Record<string, unknown>,
  hookCommand: string,
): { updated: Record<string, unknown>; changed: boolean } {
  const patched = patchHookGroup(existing, CURSOR_HOOK_EVENT, { command: hookCommand, timeout: 30 });
  if (existing.version !== undefined) return patched;
  return { updated: { version: 1, ...patched.updated }, changed: true };
}

/** Whether a Codex config.toml already declares hooks inline. */
function tomlHasInlineHooks(filePath: string): boolean {
  if (!existsSync(filePath)) return false;
  const read = readConfigFile(filePath, "toml");
  if (read.data) {
    const hooks = read.data.hooks;
    return Boolean(hooks && typeof hooks === "object" && Object.keys(hooks).length > 0);
  }
  // Unparseable: look for a hooks table header rather than guess.
  return /^\s*\[\[?\s*hooks\b/m.test(read.text ?? "");
}

export function codexTomlSnippet(hookCommand: string): string {
  return [
    `[[hooks.${CODEX_HOOK_EVENT}]]`,
    `matcher = ${JSON.stringify(CODEX_HOOK_MATCHER)}`,
    "",
    `[[hooks.${CODEX_HOOK_EVENT}.hooks]]`,
    `type = "command"`,
    `command = ${JSON.stringify(hookCommand)}`,
    "timeout = 30",
  ].join("\n");
}

function readJsonObject(filePath: string): Record<string, unknown> {
  if (!existsSync(filePath)) return {};
  const raw = readFileSync(filePath, "utf-8").trim();
  if (!raw) return {};
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${filePath} does not contain a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

function writeJsonAtomicWithBackup(filePath: string, data: Record<string, unknown>): string | undefined {
  mkdirSync(dirname(filePath), { recursive: true });
  let backupPath: string | undefined;
  let mode = 0o600;
  if (existsSync(filePath)) {
    try { mode = statSync(filePath).mode & 0o777; } catch { /* default 0o600 */ }
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    backupPath = `${filePath}.bak.${stamp}`;
    copyFileSync(filePath, backupPath);
  }
  const tmpPath = `${filePath}.tmp.${process.pid}`;
  writeFileSync(tmpPath, JSON.stringify(data, null, 2) + "\n", { mode });
  renameSync(tmpPath, filePath);
  return backupPath;
}

async function askYesNo(promptText: string, defaultYes = true): Promise<boolean> {
  if (!process.stdin.isTTY) return defaultYes;
  const readline = await import("node:readline");
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  const suffix = defaultYes ? " (Y/n) " : " (y/N) ";
  const answer = await new Promise<string>((resolveAnswer) => {
    rl.question(promptText + suffix, (a) => {
      rl.close();
      resolveAnswer(a.trim().toLowerCase());
    });
  });
  if (!answer) return defaultYes;
  return answer === "y" || answer === "yes";
}

async function applyHookPatch(opts: {
  label: string;
  path: string;
  patch: (existing: Record<string, unknown>) => { updated: Record<string, unknown>; changed: boolean };
  describe: string;
  hookCmd: string;
  note: string;
  dryRun: boolean;
  autoYes: boolean;
  summary: InitSummary;
}): Promise<InitStatus> {
  try {
    const existing = readJsonObject(opts.path);
    const { updated, changed } = opts.patch(existing);
    if (!changed) {
      console.log(chalk.green(`  ${opts.label} ClawVet guard hook is already configured.\n`));
      return "unchanged";
    }
    if (opts.dryRun) {
      console.log(chalk.dim(`  [dry-run] Would add ${opts.describe}:`));
      console.log(chalk.dim(`    ${opts.hookCmd}\n`));
      return "dry-run";
    }
    const proceed = opts.autoYes || await askYesNo(`  Add ClawVet guard hook to ${opts.path} (scans only skills, rules, hooks & MCP configs; backup created)?`, true);
    if (!proceed) {
      console.log(chalk.dim(`  Skipped ${opts.label} hooks.\n`));
      return "skipped";
    }
    const backup = writeJsonAtomicWithBackup(opts.path, updated);
    if (backup) {
      opts.summary.backups.push(backup);
      console.log(chalk.dim(`  Backup saved: ${backup}`));
    }
    console.log(chalk.green(`  Configured ${opts.label} guard hook in ${opts.path}`));
    console.log(chalk.dim(`${opts.note}\n`));
    return "configured";
  } catch (err) {
    console.error(chalk.red(`  Could not update ${opts.path}: ${err instanceof Error ? err.message : String(err)}\n`));
    process.exitCode = 1;
    return "skipped";
  }
}

export async function initCommand(options: InitOptions = {}): Promise<InitSummary> {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const dryRun = Boolean(options.dryRun);
  const autoYes = Boolean(options.yes);

  console.log(chalk.bold(`\nClawVet Init${dryRun ? " (dry run)" : ""} — One-command agent security setup\n`));

  const built = buildGateConfig(options.blockAt, {
    strict: options.strict,
    semantic: options.semantic,
  });
  const targets = detectInitTargets(env, options);

  const summary: InitSummary = {
    dryRun,
    openclaw: targets.openclawConfig ? "skipped" : "not-detected",
    claude: targets.claudeSettings ? "skipped" : "not-detected",
    codex: targets.codexHooks ? "skipped" : "not-detected",
    cursor: targets.cursorHooks ? "skipped" : "not-detected",
    backups: [],
    writablePaths: built.writable,
    fixedPermissions: [],
    failedPermissions: [],
  };

  // 1. OpenClaw installPolicy setup
  if (targets.openclawConfig) {
    const ocPath = targets.openclawConfig.path;
    console.log(chalk.cyan(`Detected OpenClaw config: ${ocPath}${targets.openclawConfig.exists ? "" : " (will create)"}`));
    try {
      const existing = readJsonObject(ocPath);
      const { updated, changed } = patchOpenClawConfig(existing, built.config);
      if (!changed) {
        console.log(chalk.green("  OpenClaw security.installPolicy is already up to date.\n"));
        summary.openclaw = "unchanged";
      } else if (dryRun) {
        console.log(chalk.dim("  [dry-run] Would patch security.installPolicy with:"));
        console.log(chalk.dim(JSON.stringify(built.config.security.installPolicy, null, 2).replace(/^/gm, "    ")));
        console.log();
        summary.openclaw = "dry-run";
      } else {
        const proceed = autoYes || await askYesNo(`  Patch ${ocPath} with ClawVet install gate (backup created automatically)?`, true);
        if (proceed) {
          const backup = writeJsonAtomicWithBackup(ocPath, updated);
          if (backup) {
            summary.backups.push(backup);
            console.log(chalk.dim(`  Backup saved: ${backup}`));
          }
          console.log(chalk.green(`  Configured OpenClaw install gate in ${ocPath}\n`));
          summary.openclaw = "configured";
        } else {
          console.log(chalk.dim("  Skipped OpenClaw config.\n"));
          summary.openclaw = "skipped";
        }
      }
    } catch (err) {
      console.error(chalk.red(`  Could not update ${ocPath}: ${err instanceof Error ? err.message : String(err)}\n`));
      process.exitCode = 1;
    }
  } else {
    console.log(chalk.dim("OpenClaw: not detected (~/.openclaw not found). Pass --openclaw-config <path> if stored elsewhere.\n"));
  }

  // 2. Writable path preflight for OpenClaw (chmod go-w)
  if (built.writable.length > 0 && (targets.openclawConfig || options.fixPermissions)) {
    const quoted = built.writable.map((p) => `'${p.replace(/'/g, "'\\''")}'`).join(" ");
    console.log(chalk.yellow("Permission check: OpenClaw rejects installPolicy hooks when the binary, script, or any parent dir is group/world-writable."));
    for (const p of built.writable) console.log(chalk.yellow(`  writable: ${p}`));

    if (dryRun) {
      console.log(chalk.dim(`  [dry-run] Would tighten permissions: chmod go-w ${quoted}\n`));
    } else {
      const fix = options.fixPermissions || (!autoYes && await askYesNo("  Remove group/other write bits (chmod go-w) on those paths now?", false));
      if (fix) {
        for (const p of built.writable) {
          try {
            const mode = statSync(p).mode & 0o7777;
            chmodSync(p, mode & ~0o022);
            summary.fixedPermissions.push(p);
          } catch {
            summary.failedPermissions.push(p);
          }
        }
        if (summary.fixedPermissions.length > 0) {
          console.log(chalk.green(`  Fixed permissions on ${summary.fixedPermissions.length} path(s).`));
        }
        if (summary.failedPermissions.length > 0) {
          const remQuoted = summary.failedPermissions.map((p) => `'${p.replace(/'/g, "'\\''")}'`).join(" ");
          console.log(chalk.yellow(`  Could not chmod (may need sudo): chmod go-w ${remQuoted}`));
        }
        console.log();
      } else {
        console.log(chalk.dim(`  Run manually if OpenClaw rejects the hook: chmod go-w ${quoted}\n`));
      }
    }
  }

  // 3. Claude Code PostToolUse skill/rule/MCP guard hook
  if (targets.claudeSettings) {
    const ccPath = targets.claudeSettings.path;
    const hookCmd = buildClaudeHookCommand(built.command, built.self);
    console.log(chalk.cyan(`Detected Claude Code settings: ${ccPath}${targets.claudeSettings.exists ? "" : " (will create)"}`));
    try {
      const existing = readJsonObject(ccPath);
      const preToolCmd = options.installGate ? buildPreToolHookCommand(built.command, built.self) : undefined;
      const { updated, changed } = patchClaudeSettings(existing, hookCmd, preToolCmd);
      if (!changed) {
        console.log(chalk.green("  Claude Code ClawVet PostToolUse skill/rule guard hook is already configured.\n"));
        summary.claude = "unchanged";
      } else if (dryRun) {
        console.log(chalk.dim("  [dry-run] Would add PostToolUse (Write|Edit) hook to scan edited skills, rules, and MCP configs:"));
        console.log(chalk.dim(`    ${hookCmd}\n`));
        if (preToolCmd) console.log(chalk.dim(`  [dry-run] Would add PreToolUse (Write|Edit|MultiEdit) install gate for skill folders:\n    ${preToolCmd}\n`));
        summary.claude = "dry-run";
      } else {
        const what = preToolCmd ? "PostToolUse guard hook and PreToolUse install gate" : "PostToolUse guard hook";
        const proceed = autoYes || await askYesNo(`  Add ClawVet ${what} to ${ccPath} (scans only skills, rules & MCP configs; backup created)?`, true);
        if (proceed) {
          const backup = writeJsonAtomicWithBackup(ccPath, updated);
          if (backup) {
            summary.backups.push(backup);
            console.log(chalk.dim(`  Backup saved: ${backup}`));
          }
          console.log(chalk.green(`  Configured Claude Code guard hook in ${ccPath}\n`));
          summary.claude = "configured";
        } else {
          console.log(chalk.dim("  Skipped Claude Code settings.\n"));
          summary.claude = "skipped";
        }
      }
    } catch (err) {
      console.error(chalk.red(`  Could not update ${ccPath}: ${err instanceof Error ? err.message : String(err)}\n`));
      process.exitCode = 1;
    }
  } else {
    console.log(chalk.dim("Claude Code: not detected (~/.claude not found). Pass --claude-settings <path> if stored elsewhere.\n"));
  }

  // 4. Codex PostToolUse guard hook (after apply_patch edits).
  if (targets.codexHooks) {
    const { path: cxPath, exists, configToml } = targets.codexHooks;
    const hookCmd = buildClaudeHookCommand(built.command, built.self, "codex");
    console.log(chalk.cyan(`Detected Codex: ${cxPath}${exists ? "" : " (will create)"}`));
    if (!exists && tomlHasInlineHooks(configToml)) {
      // Codex loads both files and warns when one layer uses both formats, so
      // leave the user's config.toml alone and print the block to add.
      console.log(chalk.yellow(`  ${configToml} already declares [hooks]; Codex warns when hooks.json is added beside it.`));
      console.log(chalk.yellow("  Add this to config.toml yourself, then trust it with /hooks in Codex:"));
      console.log(chalk.dim(codexTomlSnippet(hookCmd).replace(/^/gm, "    ")) + "\n");
      summary.codex = "manual";
    } else {
      summary.codex = await applyHookPatch({
        label: "Codex",
        path: cxPath,
        patch: (existing) => patchCodexHooks(existing, hookCmd),
        describe: `${CODEX_HOOK_EVENT} (${CODEX_HOOK_MATCHER}) hook to scan edited skills, rules, hooks and MCP configs`,
        hookCmd,
        note: "  Codex runs a new or changed hook only after you review and trust it with /hooks.",
        dryRun,
        autoYes,
        summary,
      });
    }
  } else {
    console.log(chalk.dim("Codex: not detected (~/.codex not found). Pass --codex-hooks <path> if stored elsewhere.\n"));
  }

  // 5. Cursor afterFileEdit guard hook.
  if (targets.cursorHooks) {
    const hookCmd = buildClaudeHookCommand(built.command, built.self, "cursor");
    console.log(chalk.cyan(`Detected Cursor: ${targets.cursorHooks.path}${targets.cursorHooks.exists ? "" : " (will create)"}`));
    summary.cursor = await applyHookPatch({
      label: "Cursor",
      path: targets.cursorHooks.path,
      patch: (existing) => patchCursorHooks(existing, hookCmd),
      describe: `${CURSOR_HOOK_EVENT} hook to scan edited skills, rules, hooks and MCP configs`,
      hookCmd,
      // afterFileEdit has no output fields, so warnings go to stderr.
      note: "  Cursor shows its warnings in the Hooks output channel.",
      dryRun,
      autoYes,
      summary,
    });
  } else {
    console.log(chalk.dim("Cursor: not detected (~/.cursor not found). Pass --cursor-hooks <path> if stored elsewhere.\n"));
  }

  // 6. Instant payoff: run a compact multi-agent audit right away
  if (options.audit !== false && !dryRun) {
    console.log(chalk.bold("Running immediate audit of your installed skills, rules, hooks & MCP configs..."));
    await auditCommand({ summary: true, env, cwd });
  } else if (dryRun) {
    console.log(chalk.dim("[dry-run] Skipped audit execution. Run 'clawvet audit --summary' any time to inspect your machine.\n"));
  }

  return summary;
}

const AGENT_FILE_PATTERNS = [
  /(?:^|\/)SKILL\.md$/i,
  /(?:^|\/)\.claude\/(?:skills|commands|agents)\//i,
  /(?:^|\/)\.cursor\/rules\//i,
  /(?:^|\/)\.cursorrules$/i,
  /(?:^|\/)\.codex\/skills\//i,
  /(?:^|\/)(?:AGENTS|CLAUDE)\.md$/,
  /(?:^|\/)\.windsurfrules$/i,
  /(?:^|\/)\.windsurf\/rules\//i,
  /(?:^|\/)(?:\.?mcp|mcp_config|mcp-config|claude_desktop_config)\.json$/i,
  /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/i,
  // Hooks and MCP servers for Codex, Cursor, Gemini CLI, and plugins.
  /(?:^|\/)\.codex\/(?:hooks\.json|config\.toml)$/i,
  /(?:^|\/)\.cursor\/hooks\.json$/i,
  /(?:^|\/)\.gemini\/settings\.json$/i,
  /(?:^|\/)\.claude-plugin\/(?:plugin|marketplace)\.json$/i,
  /(?:^|\/)hooks\/hooks\.json$/i,
];

export function isWatchedAgentFile(filePath: string): boolean {
  const normalized = filePath.replaceAll("\\", "/");
  return AGENT_FILE_PATTERNS.some((re) => re.test(normalized));
}

/** The directory above a config folder such as .codex or .claude-plugin. */
const aboveConfigDir = (filePath: string) => dirname(dirname(filePath));

// The skill folder holding a file: the nearest folder up the tree, below a
// skills folder, that has a SKILL.md. A helper script edited inside a skill is
// that skill's code, not a rule file of its own.
function enclosingSkill(filePath: string): string | undefined {
  for (let dir = dirname(filePath), up = 0; up < 8 && basename(dir) !== "skills" && dirname(dir) !== dir; dir = dirname(dir), up++) {
    if (existsSync(join(dir, "SKILL.md"))) return dir;
  }
  return undefined;
}

export function classifyWatchedFile(filePath: string, project?: string): AuditTarget {
  const normalized = filePath.replaceAll("\\", "/");
  const base = basename(filePath);
  const at = (t: Omit<AuditTarget, "path">): AuditTarget => ({ ...t, path: filePath, project: project ?? t.root });
  const lower = normalized.toLowerCase();
  const ecosystemOf = () => lower.includes("/.claude/") ? "claude-code" : lower.includes("/.codex/") ? "codex" : "openclaw";
  if (/^SKILL\.md$/i.test(base)) {
    return { ecosystem: ecosystemOf(), kind: "skill-dir", name: basename(dirname(filePath)), path: dirname(filePath) };
  }
  if (lower.includes("/skills/")) {
    const skill = enclosingSkill(filePath);
    if (skill) return { ecosystem: ecosystemOf(), kind: "skill-dir", name: basename(skill), path: skill };
  }
  if (/\/\.codex\/config\.toml$/i.test(normalized)) {
    return at({ ecosystem: "codex", kind: "codex-config", name: base, root: aboveConfigDir(filePath) });
  }
  if (/\/\.codex\/hooks\.json$/i.test(normalized)) {
    return at({ ecosystem: "codex", kind: "hooks-config", format: "hooks", name: base, root: aboveConfigDir(filePath) });
  }
  if (/\/\.cursor\/hooks\.json$/i.test(normalized)) {
    return at({ ecosystem: "cursor", kind: "hooks-config", format: "hooks", name: base, root: aboveConfigDir(filePath) });
  }
  if (/\/\.gemini\/settings\.json$/i.test(normalized)) {
    return at({ ecosystem: "gemini", kind: "hooks-config", format: "hooks", name: base, root: aboveConfigDir(filePath) });
  }
  if (/\/\.claude-plugin\/(?:plugin|marketplace)\.json$/i.test(normalized)) {
    return at({ ecosystem: "claude-code", kind: "plugin-manifest", format: base === "marketplace.json" ? "marketplace" : undefined, name: base, root: aboveConfigDir(filePath) });
  }
  if (/\/hooks\/hooks\.json$/i.test(normalized)) {
    return at({ ecosystem: "claude-code", kind: "hooks-config", format: "hooks", name: base, root: aboveConfigDir(filePath) });
  }
  if (/(?:\.?mcp|mcp_config|mcp-config|claude_desktop_config)\.json$/i.test(base)) {
    return at({ ecosystem: "mcp", kind: "mcp-config", name: `mcp:${base}`, root: dirname(filePath) });
  }
  if (/^settings(?:\.local)?\.json$/i.test(base) && normalized.includes("/.claude/")) {
    return at({ ecosystem: "claude-code", kind: "claude-settings", name: base, root: aboveConfigDir(filePath) });
  }
  if (/\/\.claude\/agents\/.+\.md$/i.test(normalized)) {
    return { ecosystem: "claude-code", kind: "agent-file", name: base, path: filePath };
  }
  return { ecosystem: "claude-code", kind: "rule-file", name: base, path: filePath };
}

/**
 * The files an edit hook payload names, per agent.
 * - claude: tool_input.file_path (https://code.claude.com/docs/en/hooks, PostToolUse).
 * - codex: PostToolUse for apply_patch carries the patch text in
 *   tool_input.command (https://learn.chatgpt.com/docs/hooks); the paths are
 *   its "*** Add File: ", "*** Update File: " and "*** Move to: " headers,
 *   relative to the session cwd (openai/codex codex-rs/apply-patch/src/parser.rs
 *   at 065e18b, lines 37-43). Deleted files are not scanned.
 * - cursor: afterFileEdit carries the absolute file_path at the top level
 *   (https://cursor.com/docs/agent/hooks, afterFileEdit).
 */
export function editedFiles(payload: unknown, agent: HookAgent = "claude"): string[] {
  if (!payload || typeof payload !== "object") return [];
  const p = payload as { tool_input?: unknown; file_path?: unknown; cwd?: unknown };
  const input = p.tool_input && typeof p.tool_input === "object" ? (p.tool_input as Record<string, unknown>) : {};
  const cwd = typeof p.cwd === "string" ? p.cwd : process.cwd();
  const out: string[] = [];
  const add = (value: unknown) => {
    if (typeof value === "string" && value.trim() && out.length < 32) out.push(resolve(cwd, value.trim()));
  };
  if (agent === "cursor") add(p.file_path);
  add(input.file_path);
  add(input.path);
  if (agent === "codex" && typeof input.command === "string") {
    for (const line of input.command.split("\n")) {
      const m = /^\*\*\* (?:Add File|Update File|Move to): (.+)$/.exec(line.trimEnd());
      if (m) add(m[1]);
    }
  }
  return [...new Set(out)];
}

/**
 * Lightweight edit hook for Claude Code, Codex and Cursor. Reads hook JSON
 * from stdin, returns immediately for normal source files, and warns if a
 * written or edited skill, rule, hook or MCP config has security risks:
 * Claude Code and Codex get a `systemMessage` (shown to the user) and
 * `hookSpecificOutput.additionalContext` (given to the model) on stdout, both
 * documented for PostToolUse; Cursor's afterFileEdit has no output fields, so the warning
 * goes to stderr, which Cursor shows in its Hooks output channel.
 */
export async function claudeHookCommand(options: { agent?: HookAgent } = {}): Promise<void> {
  const agent = options.agent ?? "claude";
  let raw = "";
  try {
    const chunks: Buffer[] = [];
    let size = 0;
    const deadline = setTimeout(() => process.exit(0), 2000);
    try {
      for await (const chunk of process.stdin) {
        size += (chunk as Buffer).length;
        if (size > 512 * 1024) return;
        chunks.push(chunk as Buffer);
      }
    } finally { clearTimeout(deadline); }
    raw = Buffer.concat(chunks).toString("utf-8").trim();
  } catch {
    return;
  }
  if (!raw) return;

  let payload: unknown;
  try {
    payload = JSON.parse(raw);
  } catch {
    return;
  }
  const cwd = typeof (payload as { cwd?: unknown })?.cwd === "string" ? (payload as { cwd: string }).cwd : undefined;
  const files = editedFiles(payload, agent).filter((f) => isWatchedAgentFile(f) && existsSync(f));
  if (!files.length) return;

  const messages: string[] = [];
  const skillsSeen = new Set<string>();
  for (const filePath of files) {
    try {
      const target = classifyWatchedFile(filePath, cwd);
      // A skill gets the install gate's own decision, so the hook never warns
      // about a skill the gate would allow, or stays quiet about one it would stop.
      if (target.kind === "skill-dir") {
        if (skillsSeen.has(target.path)) continue;
        skillsSeen.add(target.path);
        const { response } = await evaluateSkill(target.path, { skillName: target.name });
        if (response.decision === "allow") continue;
        const why = response.reason ? ` ${sanitizeTerminal(response.reason).slice(0, 400)}` : "";
        messages.push(`ClawVet ${response.decision === "block" ? "would block" : "asks you to review"} the skill at ${sanitizeTerminal(target.path)}.${why} Run 'clawvet scan ${target.path}' to inspect.`);
        continue;
      }
      const result = await scanAuditTarget(target);
      const risky =
        result.status === "failed" ||
        result.riskGrade === "C" ||
        result.riskGrade === "D" ||
        result.riskGrade === "F" ||
        result.findingsCount.critical > 0 ||
        result.findingsCount.high > 0;
      if (!risky) continue;

      const top = result.findings
        .filter((f) => f.severity === "critical" || f.severity === "high" || f.severity === "medium")
        .slice(0, 3)
        .map((f) => `[${f.severity}] ${sanitizeTerminal(f.title)}`)
        .join("; ");
      messages.push(`ClawVet security warning for ${sanitizeTerminal(filePath)}: Grade ${result.riskGrade} (risk ${Math.round(result.riskScore)}/100)${top ? ` — ${top}` : ""}. Run 'clawvet scan ${filePath}' to inspect.`);
    } catch {
      // Advisory hook must never crash the agent's edits.
    }
  }
  if (!messages.length) return;
  if (agent === "cursor") process.stderr.write(messages.join("\n") + "\n");
  // systemMessage is shown to the user. additionalContext reaches the model
  // too, which matters when the agent wrote the risky file itself.
  else process.stdout.write(JSON.stringify({
    systemMessage: messages.join("\n"),
    hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: messages.join("\n") },
  }) + "\n");
}
