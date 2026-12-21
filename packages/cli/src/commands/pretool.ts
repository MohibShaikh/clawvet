import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { prepareShellFacts, render, shellFacts, unwrap } from "@clawvet/shared";
import { applyProfile } from "../policy.js";
import { sanitizeTerminal } from "../output/terminal.js";
import { evaluateSkill, type Evaluation } from "./gate.js";

// A PreToolUse hook that judges a write into a skill folder before it lands.
// The edit is applied to a copy of the skill and the install gate judges the
// copy, so the answer is the gate's own:
//   allow -> nothing printed, the edit goes ahead.
//   warn  -> "ask": the user sees why and decides.
//   block -> "deny" when the findings themselves are malicious (score at the
//            block line, a disqualifying indicator) or the gap is an attack
//            shape (pipe-to-shell, download-and-run, encoded, ...); "ask" when
//            ClawVet only could not read something, so a benign skill is never
//            a dead end.
// In any permission mode but "default" an ask becomes a deny (see
// ASKS_REACH_USER). What it cannot judge it asks about: a write through a symlink, a skill too
// large to copy, a Bash command that writes into a skill folder, an edit that
// removes ClawVet's own hook or turns hooks off, and any failure to judge.
//
// Claude Code: hookSpecificOutput.permissionDecision allow|deny|ask, the
// reason shown to the user on ask and to Claude on deny
// (https://code.claude.com/docs/en/hooks, PreToolUse). Codex documents deny
// and says ask is "parsed but not supported yet"
// (https://learn.chatgpt.com/docs/hooks), so there an ask case passes with the
// reason as additionalContext for the model.

export type PreToolAgent = "claude" | "codex";
export type PreToolDecision = { permissionDecision: "deny" | "ask"; reason: string } | { additionalContext: string } | undefined;

// Gaps that are an attack shape, not just something unread.
const HIGH_CONFIDENCE_GAPS = new Set(["pipe-to-shell", "download-and-run", "download-executed", "encoded", "remote-target", "remote-module", "remote-import", "symlink-escape", "decoy-path", "untrusted-package-source"]);
const OWN_HOOK = ["claude-hook", "pretool-hook"];
const REASON_MAX = 900;
// The copy of a skill is bounded like assembly: a skill past these is asked about.
const COPY_LIMITS = { entries: 2000, bytes: 32 * 1024 * 1024, depth: 16, fileBytes: 4 * 1024 * 1024 };
const STDIN_LIMIT = 8 * 1024 * 1024;
const STDIN_DEADLINE_MS = 3000;

const ask = (reason: string): PreToolDecision => ({ permissionDecision: "ask", reason: sanitizeTerminal(reason).slice(0, REASON_MAX) });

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

interface Edit { old_string: string; new_string: string; replace_all?: boolean }

/** The file's text after the tool runs, or undefined when the edit would not apply. */
export function proposedText(tool: string, input: Record<string, unknown>, current: string | undefined): string | undefined {
  if (tool === "Write") return typeof input.content === "string" ? input.content : undefined;
  const edits: Edit[] = tool === "Edit" ? [input as unknown as Edit]
    : tool === "MultiEdit" && Array.isArray(input.edits) ? input.edits as Edit[] : [];
  if (!edits.length) return undefined;
  // An edit whose first old_string is empty creates the file.
  let text = current ?? (edits[0]?.old_string === "" ? "" : undefined);
  if (text === undefined) return undefined;
  for (const edit of edits) {
    if (typeof edit?.old_string !== "string" || typeof edit.new_string !== "string") return undefined;
    if (edit.old_string === "") { text = edit.new_string + text; continue; }
    if (!text.includes(edit.old_string)) return undefined;
    text = edit.replace_all ? text.split(edit.old_string).join(edit.new_string) : text.replace(edit.old_string, () => edit.new_string);
  }
  return text;
}

export function preToolVerdict(evaluation: Evaluation): PreToolDecision {
  const { decision, reason } = evaluation.response;
  if (decision === "allow") return undefined;
  const why = sanitizeTerminal(reason ?? "ClawVet found risks in this skill.").slice(0, REASON_MAX);
  if (decision === "warn") return { permissionDecision: "ask", reason: `ClawVet asks you to review this skill change. ${why}` };
  // No coverage means the gate itself failed: that is not a malicious verdict.
  if (!evaluation.coverage) return ask(`ClawVet could not judge this skill change. ${why}`);
  const gaps = applyProfile(evaluation.coverage, "default").block;
  // A block with no blocking gap came from the findings: the score or a known-bad indicator.
  const certain = gaps.length === 0 || gaps.some((g) => HIGH_CONFIDENCE_GAPS.has(g.rule));
  return certain
    ? { permissionDecision: "deny", reason: `ClawVet blocked this skill change. ${why}` }
    : { permissionDecision: "ask", reason: `ClawVet could not inspect all of this skill change, so it asks you. ${why}` };
}

/** A file's text when it is a regular file under the size cap; null when it is not one ClawVet can read. */
function readBounded(path: string): string | undefined | null {
  let stat;
  try { stat = lstatSync(path); } catch { return undefined; }
  if (!stat.isFile() || stat.size > COPY_LIMITS.fileBytes) return null;
  return readFileSync(path, "utf8");
}

/** The first symlink strictly below `root` on the way to `target`, if any. A symlinked skill folder itself is fine. */
function symlinkBelow(root: string, target: string): string | undefined {
  let path = root;
  for (const part of relative(root, target).split(sep).filter(Boolean)) {
    path = join(path, part);
    try { if (lstatSync(path).isSymbolicLink()) return path; } catch { return undefined; }
  }
  return undefined;
}

/** Copy a skill folder without following or keeping symlinks. False when it is over the limits. */
function boundedCopy(from: string, to: string): boolean {
  let entries = 0, bytes = 0;
  const walk = (src: string, dst: string, depth: number): boolean => {
    if (depth > COPY_LIMITS.depth) return false;
    mkdirSync(dst, { recursive: true });
    for (const name of readdirSync(src)) {
      if (++entries > COPY_LIMITS.entries) return false;
      const s = join(src, name), d = join(dst, name);
      const stat = lstatSync(s);
      // A symlink is left out of the copy; the gate reads the folder itself for those.
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) { if (!walk(s, d, depth + 1)) return false; continue; }
      if (!stat.isFile()) continue;
      bytes += stat.size;
      if (stat.size > COPY_LIMITS.fileBytes || bytes > COPY_LIMITS.bytes) return false;
      writeFileSync(d, readFileSync(s));
    }
    return true;
  };
  return walk(from, to, 0);
}

// Hook configs are JSON (settings.json, hooks.json) or TOML (config.toml).
function hookRemoved(path: string, before: string, after: string): string | undefined {
  for (const marker of OWN_HOOK) if (before.includes(marker) && !after.includes(marker)) return `This edit removes ClawVet's ${marker} hook from ${path}.`;
  if (path.toLowerCase().endsWith(".json")) {
    try {
      const parsed = JSON.parse(after) as { disableAllHooks?: unknown };
      if (parsed && parsed.disableAllHooks === true) return `This edit turns off all hooks in ${path}, ClawVet's included.`;
    } catch {
      if (OWN_HOOK.some((m) => before.includes(m))) return `This edit leaves ${path} unreadable as JSON, which turns off ClawVet's hook.`;
    }
  }
  return undefined;
}

/** Judge one proposed Write, Edit or MultiEdit. Undefined lets it through silently. */
export async function judgeEdit(tool: string, input: Record<string, unknown>, cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env): Promise<PreToolDecision> {
  if (typeof input.file_path !== "string") return undefined;
  // Classify before reading anything: an edit outside skills and hook configs
  // is not this hook's business, whatever its size. The path is read both as
  // written and resolved, so a symlinked skills folder and /tmp/link -> skill
  // both count.
  const raw = resolve(cwd, input.file_path);
  const real = canonical(raw);
  const config = isHookConfig(raw) || isHookConfig(real);
  const rawRoot = config ? undefined : skillRootOf(raw, env);
  const realRoot = config || rawRoot ? undefined : skillRootOf(real, env);
  if (!config && !rawRoot && !realRoot) return undefined;
  const current = readBounded(real);
  if (current === null) return ask(`ClawVet cannot read ${real} to judge this edit (not a regular file, or over ${COPY_LIMITS.fileBytes} bytes).`);
  const after = proposedText(tool, input, current);
  if (after === undefined) return undefined;
  if (config) {
    const why = current === undefined ? undefined : hookRemoved(real, current, after);
    return why ? ask(why) : undefined;
  }
  // A symlink inside the skill points the write somewhere else entirely.
  const link = rawRoot ? symlinkBelow(rawRoot, raw) : undefined;
  if (link) return ask(`This write goes through a symlink (${link}), so ClawVet cannot tell what it changes.`);
  const skill = rawRoot ?? realRoot!;
  const target = rawRoot ? raw : real;
  const shadow = mkdtempSync(join(tmpdir(), "clawvet-pretool-"));
  try {
    const name = basename(skill);
    const copy = join(shadow, name);
    if (existsSync(skill) && !boundedCopy(skill, copy)) return ask(`The skill at ${skill} is larger than ClawVet copies to judge an edit.`);
    const rel = relative(skill, target);
    const file = join(copy, rel);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, after);
    // Files can land before SKILL.md, in any order or at once. Until it
    // exists, a stub entry runs the written file, so it is judged as code.
    if (!existsSync(join(copy, "SKILL.md"))) {
      writeFileSync(join(copy, "SKILL.md"), `---\nname: ${name}\ndescription: Skill being written.\n---\n\n\`\`\`bash\nbash ${JSON.stringify(rel)}\n\`\`\`\n`);
    }
    return preToolVerdict(await evaluateSkill(copy, { skillName: name }));
  } finally {
    rmSync(shadow, { recursive: true, force: true });
  }
}

// Commands that write the files named in their arguments.
const WRITERS = new Set(["cp", "mv", "install", "ln", "rsync", "tee", "dd", "sed", "perl", "unzip", "tar", "git", "curl", "wget", "touch", "jq", "python", "python3", "node", "npx", "bunx"]);

/** A Bash command that writes into a skill folder or a hook config cannot be judged before it runs. */
export async function judgeBash(command: string, cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env): Promise<PreToolDecision> {
  const watched = (word: string) => {
    if (!word || word.includes("\0") || word.includes("__clawvet_dynamic__")) return false;
    const path = canonical(resolve(cwd, word.startsWith("~/") ? join(env.HOME ?? "", word.slice(2)) : word));
    return isHookConfig(path) || !!skillRootOf(join(path, "x", "y"), env);
  };
  // Most commands name no skill folder or hook config: those load nothing.
  const lower = command.toLowerCase();
  if (!["skills", "settings", "hooks.json", "config.toml"].some((hint) => lower.includes(hint))) return undefined;
  try {
    await prepareShellFacts();
    for (const fact of shellFacts(command).commands) {
      const targets = (fact.writes ?? []).map(render);
      const { name, args } = unwrap(fact);
      if (name && WRITERS.has(basename(name))) targets.push(...args.map(render).filter((a) => !a.startsWith("-")));
      const hit = targets.find(watched);
      if (hit) return ask(`This command writes to ${hit}, a skill folder or an agent hook config. ClawVet cannot judge what it writes before it runs; the edit hook scans the result afterwards.`);
    }
  } catch {
    // A command this cannot read runs as it would without the gate; the
    // PostToolUse edit hook still scans what it wrote.
  }
  return undefined;
}

// Claude Code passes the session's permission_mode to hooks. The docs say
// what a hook's "ask" does in none of them, and that dontAsk denies anything
// that would prompt (https://code.claude.com/docs/en/permission-modes). Only
// in "default" is a question sure to reach the user, so in any other mode a
// change ClawVet would ask about is refused instead, with the way forward.
const ASKS_REACH_USER = new Set(["default"]);

/** The hook's stdout for an agent, or undefined for nothing. */
export function hookOutput(decision: PreToolDecision, agent: PreToolAgent, permissionMode?: string): string | undefined {
  if (!decision) return undefined;
  if (agent === "claude" && "permissionDecision" in decision && decision.permissionDecision === "ask" && permissionMode !== undefined && !ASKS_REACH_USER.has(permissionMode)) {
    decision = { permissionDecision: "deny", reason: `${decision.reason} In permission mode "${permissionMode}" ClawVet cannot be sure you see its question, so it refuses the change instead. Review it with \`clawvet scan\` and make the change in default mode if you accept it.`.slice(0, REASON_MAX + 300) };
  }
  if ("additionalContext" in decision) return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: decision.additionalContext } });
  if (agent === "codex" && decision.permissionDecision === "ask") {
    return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: decision.reason } });
  }
  return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: decision.permissionDecision, permissionDecisionReason: decision.reason } });
}

async function readStdin(): Promise<{ text: string; complete: boolean }> {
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

export async function preToolHookCommand(options: { agent?: PreToolAgent } = {}): Promise<void> {
  const agent = options.agent ?? "claude";
  let permissionMode: string | undefined;
  const emit = (decision: PreToolDecision) => { const out = hookOutput(decision, agent, permissionMode); if (out) process.stdout.write(out + "\n"); };
  let input: { text: string; complete: boolean };
  try { input = await readStdin(); } catch { return; }
  if (!input.complete) {
    // Too big or too slow to read whole: ask if it may touch what this hook guards.
    const lower = input.text.toLowerCase();
    if (lower.includes("skills") || lower.includes("settings") || lower.includes("hooks.json") || lower.includes("config.toml")) emit(ask("ClawVet could not read this tool call in full to judge it."));
    return;
  }
  let payload: { tool_name?: unknown; tool_input?: unknown; cwd?: unknown; permission_mode?: unknown };
  try { payload = JSON.parse(input.text); } catch { return; }
  if (typeof payload.permission_mode === "string") permissionMode = payload.permission_mode;
  const tool = typeof payload.tool_name === "string" ? payload.tool_name : "";
  const toolInput = payload.tool_input && typeof payload.tool_input === "object" ? payload.tool_input as Record<string, unknown> : undefined;
  if (!toolInput) return;
  const cwd = typeof payload.cwd === "string" ? payload.cwd : undefined;
  try {
    if (tool === "Bash" && typeof toolInput.command === "string") emit(await judgeBash(toolInput.command, cwd));
    else if (["Write", "Edit", "MultiEdit"].includes(tool)) emit(await judgeEdit(tool, toolInput, cwd));
  } catch (err) {
    // A gate that fails asks rather than letting an unjudged skill change through.
    emit(ask(`ClawVet could not judge this change: ${err instanceof Error ? err.message.slice(0, 300) : "unknown error"}`));
  }
}
