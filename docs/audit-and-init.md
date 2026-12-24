# What audit reads and init sets up

`clawvet audit` reads the same files the agents load. Hook commands, MCP server commands and plugin monitors are scanned as shell. When a hook names a script inside the repo, plugin or config folder it runs from (for example `"${CLAUDE_PLUGIN_ROOT}"/scripts/check.sh`), the script is scanned with it. A config that is too large (256 KiB per file, 16 MiB for `~/.claude.json`) or does not parse is reported as incomplete and fails the audit. It is never skipped.

| Agent | Files |
|---|---|
| OpenClaw | skill folders under `skills/`, `.agents/skills/`, the state dir and workshop dirs |
| Claude Code | skills, `commands/`, `agents/` (subagent frontmatter hooks and MCP servers too), `CLAUDE.md`, `settings.json` hooks, installed plugins (`plugin.json`, `hooks/hooks.json`, `.mcp.json`, `.lsp.json`, monitors, plugin skills, agents and commands), marketplace catalogs |
| Codex | skills, `AGENTS.md`, `hooks.json` and `config.toml` (`[hooks]` and `[mcp_servers.*]`) in the repo's `.codex/` and in `$CODEX_HOME` |
| Cursor | `.cursorrules`, `.cursor/rules/`, `.cursor/hooks.json` in the repo and in your home folder |
| Gemini CLI | `hooks` and `mcpServers` in `.gemini/settings.json`, project and user |
| Windsurf | `.windsurfrules`, `.windsurf/rules/` |
| MCP | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` (JSONC and `inputs` allowed), the VS Code user `mcp.json`, Copilot's `mcp-config.json`, `~/.claude.json` (user and per-project servers), Claude Desktop, Windsurf `mcp_config.json` |

Use `--ecosystem <name>` to audit one of them.

The audit counts everything it checked and lists only what needs you, with up to two reasons each. `--all` prints the full report for every item, and what they can reach together. `--format json` has everything too.

## Edit guards

`clawvet init` adds a guard hook to each agent it finds. The hook scans a file the agent just wrote when that file is a skill, rule, hook config or MCP config. For a skill, including a helper script inside its folder, it warns when the install gate would warn or block. Ordinary source files are ignored.

| Agent | Where | Event |
|---|---|---|
| Claude Code | `~/.claude/settings.json` | `PostToolUse`, matcher `Write\|Edit\|MultiEdit` |
| Codex | `$CODEX_HOME/hooks.json` (default `~/.codex`) | `PostToolUse`, matcher `apply_patch\|Edit\|Write` |
| Cursor | `~/.cursor/hooks.json` | `afterFileEdit` |

Codex runs a new hook only after you trust it with `/hooks`. If your Codex `config.toml` already has a `[hooks]` table, init leaves it alone and prints the block to paste, because Codex warns when one folder uses both formats. Cursor's `afterFileEdit` has no output fields, so the warning appears in Cursor's Hooks output channel. Every write keeps a timestamped `.bak` copy, a second run changes nothing, and `--dry-run` shows the plan without writing. Use `--skip-codex`, `--skip-cursor`, `--codex-hooks <path>` or `--cursor-hooks <path>` to change what it touches.

On Linux and macOS, the Claude Code hooks start with `hook.sh`, a short shell script in the clawvet package. It ends the call when the edit or command names no skill, rule or agent config, and follows symlinks for the install gate. Everything else, including any call it does not recognise, goes to ClawVet in Node.

## OpenClaw install gate (opt-in)

`clawvet init` leaves OpenClaw alone unless you pass `--install-gate`, or an option that only configures the gate (`--strict`, `--semantic`, `--block-at`, `--openclaw-config`). A gate that is already set up is kept up to date.

## Claude Code install gate (opt-in)

`clawvet init --install-gate` also adds a `PreToolUse` hook, matcher `Write|Edit|MultiEdit|Bash`. Before a write into a skill folder lands, ClawVet applies it to a copy of the skill and runs the install gate on that copy:

- allow: the write goes ahead and nothing is shown.
- warn: Claude Code asks you, with the reason.
- block: denied when the findings are malicious or the gap is an attack shape (pipe-to-shell, download-and-run, encoded code, a remote module). If ClawVet only could not read something, it asks instead.

It asks about what it cannot judge: a write through a symlink inside the skill, a skill too large to copy, a Bash command that writes into a skill folder or an agent hook config, an edit that removes one of ClawVet's hooks or sets `disableAllHooks`, and any failure of its own. A script written before its SKILL.md is judged as code the skill runs. On the 945 cached ClawHub versions, all benign, the split was 74.1% allow, 21.8% ask and 4.1% deny (measured on 71aeb6c and again on 4b89d05). Most denies are a download piped to a shell, in SKILL.md or in a bundled test or script. Codex documents `deny` for `PreToolUse` but not `ask` yet, so the gate is written for Claude Code only. Claude Code's docs don't say what a hook's `ask` does in any permission mode but `default`, and `dontAsk` denies anything that would prompt. So the gate asks only in `default` mode. In `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions` or `plan` it refuses the change instead, and says how to review it with `clawvet scan`. The hook uses only documented hook output, never approves anything itself, and never calls Claude.
