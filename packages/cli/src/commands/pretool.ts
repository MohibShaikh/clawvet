import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { applyProfile } from "../policy.js";
import { sanitizeTerminal } from "../output/terminal.js";
import { evaluateSkill, type Evaluation } from "./gate.js";

// A PreToolUse hook that judges a write into a skill folder before it lands.
// The edit is applied to a copy of the skill and the install gate judges the
// copy, so the answer is the gate's own:
//   allow -> nothing printed, the edit goes ahead.
//   warn  -> "ask": the user sees why and decides.
//   block -> "deny" when the findings themselves are malicious (score at the
//            block line, a disqualifying indicator) or the gap is a
//            high-confidence one (pipe-to-shell, download-and-run, encoded);
//            "ask" when ClawVet only could not read something, so a benign
//            skill is never a dead end.
// An edit that would remove ClawVet's own hook from an agent config asks too.
//
// Claude Code: hookSpecificOutput.permissionDecision allow|deny|ask, the
// reason shown to the user on ask and to Claude on deny
// (https://code.claude.com/docs/en/hooks, PreToolUse). Codex documents deny
// and says ask is "parsed but not supported yet"
// (https://learn.chatgpt.com/docs/hooks), so there an ask case passes with the
// reason as additionalContext for the model.

export type PreToolAgent = "claude" | "codex";
export type PreToolDecision = { permissionDecision: "deny" | "ask"; reason: string } | { additionalContext: string } | undefined;

const SKILL_ROOTS = [`${sep}.claude${sep}skills${sep}`, `${sep}.codex${sep}skills${sep}`];
// Gaps that are an attack shape, not just something unread.
const HIGH_CONFIDENCE_GAPS = new Set(["pipe-to-shell", "download-and-run", "download-executed", "encoded", "remote-target", "remote-module", "remote-import", "symlink-escape", "decoy-path", "untrusted-package-source"]);
const HOOK_CONFIGS = [`${sep}.claude${sep}settings.json`, `${sep}.claude${sep}settings.local.json`, `${sep}.codex${sep}hooks.json`, `${sep}.codex${sep}config.toml`];
const OWN_HOOK = ["claude-hook", "pretool-hook"];
const REASON_MAX = 900;

/** The skill folder a path is in: the folder right under a skills folder. */
export function skillRootOf(path: string): string | undefined {
  const full = resolve(path);
  for (const marker of SKILL_ROOTS) {
    const at = full.lastIndexOf(marker);
    if (at < 0) continue;
    const rest = full.slice(at + marker.length);
    const name = rest.split(sep)[0];
    if (name && rest.includes(sep)) return full.slice(0, at + marker.length) + name;
  }
  return undefined;
}

interface Edit { old_string: string; new_string: string; replace_all?: boolean }

/** The file's text after the tool runs, or undefined when the edit would not apply. */
export function proposedText(tool: string, input: Record<string, unknown>, current: string | undefined): string | undefined {
  if (tool === "Write") return typeof input.content === "string" ? input.content : undefined;
  const edits: Edit[] = tool === "Edit" ? [input as unknown as Edit]
    : tool === "MultiEdit" && Array.isArray(input.edits) ? input.edits as Edit[] : [];
  if (!edits.length || current === undefined) return undefined;
  let text = current;
  for (const edit of edits) {
    if (typeof edit?.old_string !== "string" || typeof edit.new_string !== "string" || !text.includes(edit.old_string)) return undefined;
    text = edit.replace_all ? text.split(edit.old_string).join(edit.new_string) : text.replace(edit.old_string, () => edit.new_string);
  }
  return text;
}

export function preToolVerdict(evaluation: Evaluation): PreToolDecision {
  const { decision, reason } = evaluation.response;
  if (decision === "allow") return undefined;
  const why = sanitizeTerminal(reason ?? "ClawVet found risks in this skill.").slice(0, REASON_MAX);
  if (decision === "warn") return { permissionDecision: "ask", reason: `ClawVet asks you to review this skill change. ${why}` };
  const gaps = evaluation.coverage ? applyProfile(evaluation.coverage, "default").block : [];
  // A block with no blocking gap came from the findings: the score or a known-bad indicator.
  const fromFindings = gaps.length === 0;
  const certain = fromFindings || gaps.some((g) => HIGH_CONFIDENCE_GAPS.has(g.rule));
  return certain
    ? { permissionDecision: "deny", reason: `ClawVet blocked this skill change. ${why}` }
    : { permissionDecision: "ask", reason: `ClawVet could not inspect all of this skill change, so it asks you. ${why}` };
}

/** Judge one proposed Write, Edit or MultiEdit. Undefined lets it through silently. */
export async function judgeEdit(tool: string, input: Record<string, unknown>, cwd = process.cwd()): Promise<PreToolDecision> {
  if (typeof input.file_path !== "string") return undefined;
  const target = resolve(cwd, input.file_path);
  const current = existsSync(target) ? readFileSync(target, "utf8") : undefined;
  if (HOOK_CONFIGS.some((suffix) => target.endsWith(suffix))) {
    const after = proposedText(tool, input, current);
    if (current !== undefined && after !== undefined && OWN_HOOK.some((m) => current.includes(m)) && !OWN_HOOK.some((m) => after.includes(m))) {
      return { permissionDecision: "ask", reason: `This edit removes ClawVet's hook from ${sanitizeTerminal(target)}.` };
    }
    return undefined;
  }
  const root = skillRootOf(target);
  if (!root) return undefined;
  const after = proposedText(tool, input, current);
  if (after === undefined) return undefined;
  const shadow = mkdtempSync(join(tmpdir(), "clawvet-pretool-"));
  try {
    const copy = join(shadow, root.slice(root.lastIndexOf(sep) + 1));
    if (existsSync(root)) cpSync(root, copy, { recursive: true, dereference: false, verbatimSymlinks: true });
    const file = join(copy, relative(root, target));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, after);
    // Nothing to judge until the skill has its entry file.
    if (!existsSync(join(copy, "SKILL.md"))) return undefined;
    return preToolVerdict(await evaluateSkill(copy, { skillName: copy.slice(copy.lastIndexOf(sep) + 1) }));
  } finally {
    rmSync(shadow, { recursive: true, force: true });
  }
}

/** The hook's stdout for an agent, or undefined for nothing. */
export function hookOutput(decision: PreToolDecision, agent: PreToolAgent): string | undefined {
  if (!decision) return undefined;
  if ("additionalContext" in decision) return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: decision.additionalContext } });
  if (agent === "codex" && decision.permissionDecision === "ask") {
    return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: decision.reason } });
  }
  return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: decision.permissionDecision, permissionDecisionReason: decision.reason } });
}

export async function preToolHookCommand(options: { agent?: PreToolAgent } = {}): Promise<void> {
  const agent = options.agent ?? "claude";
  let raw = "";
  try {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of process.stdin) {
      size += (chunk as Buffer).length;
      if (size > 4 * 1024 * 1024) return;
      chunks.push(chunk as Buffer);
    }
    raw = Buffer.concat(chunks).toString("utf8").trim();
  } catch {
    return;
  }
  let payload: { tool_name?: unknown; tool_input?: unknown; cwd?: unknown };
  try { payload = JSON.parse(raw); } catch { return; }
  const tool = typeof payload.tool_name === "string" ? payload.tool_name : "";
  if (!["Write", "Edit", "MultiEdit"].includes(tool) || !payload.tool_input || typeof payload.tool_input !== "object") return;
  let decision: PreToolDecision;
  try {
    decision = await judgeEdit(tool, payload.tool_input as Record<string, unknown>, typeof payload.cwd === "string" ? payload.cwd : undefined);
  } catch (err) {
    // A gate that fails asks rather than letting an unjudged skill change through.
    decision = { permissionDecision: "ask", reason: `ClawVet could not judge this skill change: ${err instanceof Error ? sanitizeTerminal(err.message).slice(0, 300) : "unknown error"}` };
  }
  const out = hookOutput(decision, agent);
  if (out) process.stdout.write(out + "\n");
}
