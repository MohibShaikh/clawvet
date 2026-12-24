import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { claudeHookNeedsScan, preToolNeedsGate } from "../../../packages/cli/src/hook-filter.js";
import { buildClaudeHookCommand, buildPreToolHookCommand } from "../../../packages/cli/src/commands/init.js";

// hook.sh answers for Node on most calls. The one mistake it must not make is
// ending a call hook-filter.ts would hand to the scanner, so every case here
// runs through both. A stub running `cat` stands in for Node: output means "passed on", and it
// must be the payload unchanged.

const SCRIPT = join(__dirname, "../../../packages/cli/src/hook.sh");
const SHELLS = ["sh", "bash"].filter((s) => spawnSync(s, ["-c", "exit 0"]).status === 0);
// An inherited UTF-8 locale must not change what the patterns see.
const RUNS = SHELLS.flatMap((shell) => [{ shell, LC_ALL: "C.UTF-8" }, { shell, LC_ALL: "" }]);
let locale: NodeJS.ProcessEnv = {};
let root: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "clawvet-hooksh-"));
  for (const d of ["h/.claude/skills/demo/scripts", "h/proj/src", "h/conf/skills/demo", "h/.Claude2/SKILLS/x", "links", "h/shut/in"]) mkdirSync(join(root, d), { recursive: true });
  for (const f of ["h/.claude/skills/demo/SKILL.md", "h/.claude/skills/demo/scripts/run.sh", "h/.claude/settings.json", "h/proj/src/a.ts", "h/proj/AGENTS.md", "h/proj/.mcp.json"]) writeFileSync(join(root, f), "x\n");
  symlinkSync(join(root, "h/.claude/skills/demo"), join(root, "links/dir"));
  symlinkSync(join(root, "h/.claude/skills/demo/scripts/run.sh"), join(root, "links/file.sh"));
  symlinkSync(join(root, "h/.claude/skills/later"), join(root, "links/dangling"));
  symlinkSync(join(root, "links"), join(root, "h/proj/twice"));
});
afterAll(() => { chmodSync(join(root, "h/shut"), 0o755); rmSync(root, { recursive: true, force: true }); });

function decide(shell: string, hook: string, stdin: string): boolean {
  const stub = join(root, "stub.sh");
  writeFileSync(stub, "cat\n");
  const run = spawnSync(shell, [SCRIPT, "sh", stub, hook], { input: stdin, encoding: "utf8", env: { ...process.env, ...locale }, maxBuffer: 4e6 });
  expect(run.stderr).toBe("");
  expect(run.status).toBe(0);
  if (run.stdout) expect(run.stdout).toBe(stdin.replace(/\n+$/, ""));
  return run.stdout !== "";
}

const call = (tool: string, input: Record<string, unknown>, cwd = join(root, "h/proj")) =>
  JSON.stringify({ session_id: "s", transcript_path: "/home/u/.claude/projects/p/t.jsonl", cwd, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: tool, tool_input: input });

// Some cases start a shell a few hundred times, which a busy machine does not finish in 5 s.
describe.each(RUNS)("hook.sh under $shell, LC_ALL=$LC_ALL", { timeout: 60_000 }, ({ shell, LC_ALL }) => {
  beforeAll(() => { locale = { LC_ALL }; });

  it("gives Node the locale it was started with", () => {
    const stub = join(root, "locale.sh");
    writeFileSync(stub, 'cat >/dev/null; printf %s "$LC_ALL"\n');
    const run = spawnSync(shell, [SCRIPT, "sh", stub, "pretool-hook"], { input: "{}", encoding: "utf8", env: { ...process.env, LC_ALL } });
    expect(run.stdout).toBe(LC_ALL);
  });

  it("answers ordinary calls itself", () => {
    const quiet = [
      call("Bash", { command: "ls -la && git commit -m \"it's \\\"done\\\"\"" }),
      call("Edit", { file_path: join(root, "h/proj/src/a.ts"), old_string: "a", new_string: "b" }),
      call("Write", { file_path: join(root, "h/proj/new/deep/b.ts"), content: "x" }),
      // The text of a file is not where it goes.
      call("Write", { file_path: join(root, "h/proj/src/a.ts"), content: 'the "file_path":"/h/.claude/skills/x" key and settings.json' }),
    ];
    for (const p of quiet) expect(decide(shell, "pretool-hook", p), p).toBe(false);
    for (const p of quiet.slice(1)) expect(decide(shell, "claude-hook", p), p).toBe(false);
  });

  it("never ends a call the full filter would pass on", () => {
    chmodSync(join(root, "h/shut"), 0o000);
    const paths = [
      "h/.claude/skills/demo/SKILL.md", "h/.claude/skills/demo/scripts/run.sh", "h/.claude/skills/new/x.sh", "h/.CLAUDE/Skills/demo/x.sh",
      "h/.claude/settings.json", "h/.claude/settings.local.json", "h/.codex/hooks.json", "h/.codex/config.toml", "h/conf/skills/demo/x.sh",
      "links/dir/scripts/run.sh", "links/dir/new/x.sh", "links/file.sh", "links/dangling/x.sh", "h/proj/twice/dir/x.sh", "h/shut/in/x.sh",
      "h/proj/src/../../.claude/skills/demo/x.sh", "h/proj/AGENTS.md", "h/proj/.mcp.json", "h/proj/src/a.ts", "h/proj/é.ts", "h/.claude/s\u212Aills/demo/x.sh",
      "h/proj/it's a \"file\".ts", "h/proj/$(touch pwned)`id`.ts", "h/proj/a*b?.ts", "h/proj/ line\nbreak.ts", "h/proj/-n", "h/proj/100%s.ts",
    ];
    const payloads = paths.flatMap((p) => ["Write", "Edit", "MultiEdit"].map((tool) => call(tool, { file_path: join(root, p), content: "x", old_string: "a", new_string: "b" })));
    payloads.push(
      call("Write", { file_path: ".claude/skills/demo/x.sh" }, join(root, "h")), call("Write", { file_path: "x.sh" }, join(root, "links/dir")),
      call("Bash", { command: "cp a ~/.claude/skills/demo/" }), call("Bash", { command: "cp a ~/.claude/SKILLS/demo/" }), call("Bash", { command: "cp a ~/.claude/s\u212Aills/demo/" }),
      call("Bash", { command: "echo {} > .codex/hooks.json" }), call("Bash", { command: "x > .CODEX/Config.toml" }), call("Read", { file_path: "/x" }),
      call("Write", { file_path: join(root, "h/.claude/skills/demo/x.sh") }).replace("skills", "\\u0073kills"),
      JSON.stringify(JSON.parse(call("Write", { file_path: join(root, "h/.claude/skills/demo/x.sh") })), null, 2),
      call("Bash", { command: "cp a ~/.claude/skills/demo/" }).replace("skills", "\\u0073kills"),
      "", "not json", "{}",
    );
    for (const p of payloads) {
      if (preToolNeedsGate({ text: p, complete: true }, {})) expect(decide(shell, "pretool-hook", p), p).toBe(true);
      if (preToolNeedsGate({ text: p, complete: true }, { CLAUDE_CONFIG_DIR: join(root, "h/conf") })) expect(decide(shell, "pretool-hook", p), p).toBe(true);
      if (claudeHookNeedsScan(p)) expect(decide(shell, "claude-hook", p), p).toBe(true);
    }
  });

  it("starts Node in the folder the hook was called from", () => {
    const stub = join(root, "pwd.sh");
    writeFileSync(stub, "cat >/dev/null; pwd -P\n");
    const run = spawnSync(shell, [SCRIPT, "sh", stub, "pretool-hook"], { input: call("Write", { file_path: join(root, "links/dir/new/x.sh") }), encoding: "utf8", cwd: join(root, "h/proj") });
    expect(run.stdout.trim()).toBe(realpathSync(join(root, "h/proj")));
  });

  it("passes a megabyte on whole", () => {
    const big = call("Write", { file_path: join(root, "h/proj/src/a.ts"), content: "x\\y\n%s".repeat(200_000) });
    expect(decide(shell, "pretool-hook", big)).toBe(true);
  });
});

describe("the hook command", () => {
  it("runs hook.sh, and does not block a call once clawvet is gone", () => {
    const dist = join(root, "my app/clawvet/dist");
    mkdirSync(dist, { recursive: true });
    const self = join(dist, "index.js");
    writeFileSync(self, "");
    // Without the script beside it, the command starts Node as before.
    expect(buildPreToolHookCommand("/usr/bin/node", self)).toBe(`/usr/bin/node '${self}' pretool-hook`);
    writeFileSync(join(dist, "hook.sh"), "exit 0\n");
    for (const command of [buildPreToolHookCommand("node", self), buildClaudeHookCommand("node", self)]) {
      expect(command).toContain("hook.sh");
      expect(spawnSync("sh", ["-c", command], { input: "{}" }).status).toBe(0);
    }
    const command = buildPreToolHookCommand("node", self);
    rmSync(join(dist, "hook.sh"));
    // Exit code 2 would block every edit.
    expect(spawnSync("sh", ["-c", command], { input: "{}" }).status).toBe(1);
  });
});
