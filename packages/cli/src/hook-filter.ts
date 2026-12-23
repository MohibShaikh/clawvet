import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";

// The cheap half of the two agent hooks. Claude Code runs them on every tool
// call, and nearly every call touches nothing they guard. Everything here uses
// only node:fs and node:path, so index.ts can turn those calls away before
// commander and the scanner load. The commands use these same functions, so
// the fast path and the full path cannot disagree about what is watched.

export type HookAgent = "claude" | "codex" | "cursor";

// ---- pretool-hook (PreToolUse) ----

export const STDIN_LIMIT = 8 * 1024 * 1024;
export const STDIN_DEADLINE_MS = 3000;

// Path segments compare case-insensitively: macOS and Windows file systems do.
const segments = (path: string) => path.split(sep).map((s) => s.toLowerCase());

/** Where Claude Code and Codex keep skills, as lowercase segment pairs, plus CLAUDE_CONFIG_DIR. */
function skillParents(env: NodeJS.ProcessEnv = process.env): string[][] {
  const out = [[".claude", "skills"], [".codex", "skills"], [".agents", "skills"]];
  if (env.CLAUDE_CONFIG_DIR) out.push([...segments(resolve(env.CLAUDE_CONFIG_DIR)).filter(Boolean), "skills"]);
  return out;
}

/** The real path of `path`: its deepest existing ancestor resolved, the rest appended. */
export function canonical(path: string): string {
  let existing = resolve(path);
  const rest: string[] = [];
  while (!existsSync(existing) && dirname(existing) !== existing) {
    rest.unshift(basename(existing));
    existing = dirname(existing);
  }
  try { existing = realpathSync(existing); } catch { /* keep the resolved path */ }
  return join(existing, ...rest);
}

/** The skill folder a path is in: the folder right under a skills folder. */
export function skillRootOf(path: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const full = resolve(path);
  const parts = full.split(sep);
  const lower = parts.map((s) => s.toLowerCase());
  for (const parent of skillParents(env)) {
    for (let i = lower.length - parent.length - 2; i >= 0; i--) {
      if (parent.every((seg, k) => lower[i + k] === seg)) {
        const end = i + parent.length;
        // A skill folder and at least one file in it.
        if (end + 1 < parts.length) return parts.slice(0, end + 1).join(sep);
      }
    }
  }
  return undefined;
}

const HOOK_CONFIG_NAMES = [[".claude", "settings.json"], [".claude", "settings.local.json"], [".codex", "hooks.json"], [".codex", "config.toml"]];
export function isHookConfig(path: string): boolean {
  const lower = segments(resolve(path));
  return HOOK_CONFIG_NAMES.some(([dir, file]) => lower.at(-1) === file && lower.at(-2) === dir);
}

export interface EditTarget { raw: string; real: string; config: boolean; rawRoot: string | undefined; realRoot: string | undefined }

/**
 * Where a Write or Edit lands, or undefined when it is outside skills and hook
 * configs. The path is read both as written and resolved, so a symlinked
 * skills folder and /tmp/link -> skill both count.
 */
export function editTarget(filePath: string, cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env): EditTarget | undefined {
  const raw = resolve(cwd, filePath);
  const real = canonical(raw);
  const config = isHookConfig(raw) || isHookConfig(real);
  const rawRoot = config ? undefined : skillRootOf(raw, env);
  const realRoot = config || rawRoot ? undefined : skillRootOf(real, env);
  if (!config && !rawRoot && !realRoot) return undefined;
  return { raw, real, config, rawRoot, realRoot };
}

const BASH_HINTS = ["skills", "settings", "hooks.json", "config.toml"];
/** Text that could name a skill folder or hook config. Most commands name neither. */
export const mayNameWatched = (text: string): boolean => {
  const lower = text.toLowerCase();
  return BASH_HINTS.some((hint) => lower.includes(hint));
};

export interface PreToolInput { text: string; complete: boolean }

export async function readPreToolStdin(): Promise<PreToolInput> {
  const chunks: Buffer[] = [];
  let size = 0;
  let complete = true;
  const reading = (async () => {
    for await (const chunk of process.stdin) {
      size += (chunk as Buffer).length;
      chunks.push(chunk as Buffer);
      if (size > STDIN_LIMIT) { complete = false; return; }
    }
  })();
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<void>((done) => { timer = setTimeout(() => { complete = false; done(); }, STDIN_DEADLINE_MS); });
  await Promise.race([reading, late]).finally(() => clearTimeout(timer));
  return { text: Buffer.concat(chunks).toString("utf8").trim(), complete };
}

/**
 * Whether a PreToolUse payload needs the gate. False means the hook prints
 * nothing. A check that fails (the working directory is gone, say) counts as
 * yes: the gate asks about what it cannot judge, and a crash here would let
 * the edit through.
 */
export function preToolNeedsGate(input: PreToolInput, env: NodeJS.ProcessEnv = process.env): boolean {
  try { return namesWatched(input, env); } catch { return true; }
}

function namesWatched(input: PreToolInput, env: NodeJS.ProcessEnv): boolean {
  if (!input.complete) return mayNameWatched(input.text);
  let payload: { tool_name?: unknown; tool_input?: unknown; cwd?: unknown };
  try { payload = JSON.parse(input.text); } catch { return false; }
  const tool = typeof payload?.tool_name === "string" ? payload.tool_name : "";
  const toolInput = payload?.tool_input && typeof payload.tool_input === "object" ? payload.tool_input as Record<string, unknown> : undefined;
  if (!toolInput) return false;
  const cwd = typeof payload.cwd === "string" ? payload.cwd : undefined;
  if (tool === "Bash" && typeof toolInput.command === "string") return mayNameWatched(toolInput.command);
  if (["Write", "Edit", "MultiEdit"].includes(tool)) {
    return typeof toolInput.file_path === "string" && editTarget(toolInput.file_path, cwd, env) !== undefined;
  }
  return false;
}

// ---- claude-hook (PostToolUse edit hook) ----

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

/** The watched files that exist, from an edit hook payload. */
export const watchedEditedFiles = (payload: unknown, agent: HookAgent = "claude"): string[] =>
  editedFiles(payload, agent).filter((f) => isWatchedAgentFile(f) && existsSync(f));

/** The edit hook's stdin, or undefined when it is empty or too large to judge. Exits 0 if it stalls. */
export async function readClaudeHookStdin(): Promise<string | undefined> {
  try {
    const chunks: Buffer[] = [];
    let size = 0;
    const deadline = setTimeout(() => process.exit(0), 2000);
    try {
      for await (const chunk of process.stdin) {
        size += (chunk as Buffer).length;
        if (size > 512 * 1024) return undefined;
        chunks.push(chunk as Buffer);
      }
    } finally { clearTimeout(deadline); }
    return Buffer.concat(chunks).toString("utf-8").trim() || undefined;
  } catch {
    return undefined;
  }
}

/** Whether an edit hook payload names a watched file. False means the hook prints nothing. */
export function claudeHookNeedsScan(raw: string, agent: HookAgent = "claude"): boolean {
  let payload: unknown;
  try { payload = JSON.parse(raw); } catch { return false; }
  return watchedEditedFiles(payload, agent).length > 0;
}

/**
 * `pretool-hook` or `claude-hook` with nothing but a valid --agent: the hook
 * and its agent. Anything else goes to commander, so usage errors stay its own.
 */
export function hookInvocation(args: string[]): { hook: "pretool-hook" | "claude-hook"; agent: HookAgent } | undefined {
  const [hook, ...rest] = args;
  if (hook !== "pretool-hook" && hook !== "claude-hook") return undefined;
  const allowed: HookAgent[] = hook === "pretool-hook" ? ["claude", "codex"] : ["claude", "codex", "cursor"];
  let agent: string = "claude";
  if (rest.length === 2 && rest[0] === "--agent") agent = rest[1];
  else if (rest.length === 1 && rest[0].startsWith("--agent=")) agent = rest[0].slice("--agent=".length);
  else if (rest.length) return undefined;
  return (allowed as string[]).includes(agent) ? { hook, agent: agent as HookAgent } : undefined;
}
