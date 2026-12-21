# ClawVet

[![CI](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml/badge.svg)](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/clawvet)](https://www.npmjs.com/package/clawvet)
[![npm downloads](https://img.shields.io/npm/dw/clawvet)](https://www.npmjs.com/package/clawvet)
[![Live Playground](https://img.shields.io/badge/playground-clawvet.vercel.app-09090b)](https://clawvet.vercel.app/)

Static and install-time security scanner for AI agent skills, rules, hooks, plugins, and MCP configs (**OpenClaw, Claude Code, Cursor, Codex, Windsurf, Gemini CLI**). ClawVet vets `SKILL.md` and every bundled script it references for prompt injection, credential theft, remote code execution, typosquatting, and rug-pull updates. It runs fully offline by default, with optional LLM (`--semantic`) and OSV.dev (`--osv`) passes when you turn them on.

**Try it with zero install:** [clawvet.vercel.app](https://clawvet.vercel.app/) (100% client-side WebAssembly Tree-sitter AST dataflow, nothing uploaded).

![ClawVet demo](clawvet-demo.gif)

## Quick start

```bash
# Install once, then run the copy you installed
npm install -g clawvet

# Audit all installed skills, rules, hooks, plugins & MCP configs on your machine (prints Machine Permissions Summary)
clawvet audit --summary

# One-command setup: OpenClaw installPolicy plus edit guards for Claude Code, Codex and Cursor (supports --dry-run)
clawvet init

# Scan a single skill (prints grade, Permissions summary, and findings)
clawvet scan ./my-skill/

# JSON output for CI/CD
clawvet scan ./my-skill/ --format json --fail-on high

# Download a whole bundle from ClawHub (or a GitHub URL) and scan it
clawvet scan weather-forecast --remote
```

`scan --format json` has a versioned schema and fixed exit codes: 0 pass, 1 the scan ran and failed, 2 the scan could not run. See [docs/json-schema.md](docs/json-schema.md). To run ClawVet as a ClawScan scanner, see [integrations/clawscan](integrations/clawscan/README.md).

Install globally rather than running `npx clawvet`: a fresh `npx` fetch executes whatever version the registry serves at that moment, and cache cleanup breaks `gate` configs. Update deliberately with `npm update -g clawvet`, and verify signed npm provenance with `npm view clawvet dist.attestations`.

## What audit reads and init sets up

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

`clawvet init` adds a guard hook to each agent it finds. The hook scans a file the agent just wrote when that file is a skill, rule, hook config or MCP config. For a skill, including a helper script inside its folder, it warns when the install gate would warn or block. Ordinary source files are ignored.

| Agent | Where | Event |
|---|---|---|
| Claude Code | `~/.claude/settings.json` | `PostToolUse`, matcher `Write\|Edit\|MultiEdit` |
| Codex | `$CODEX_HOME/hooks.json` (default `~/.codex`) | `PostToolUse`, matcher `apply_patch\|Edit\|Write` |
| Cursor | `~/.cursor/hooks.json` | `afterFileEdit` |

Codex runs a new hook only after you trust it with `/hooks`. If your Codex `config.toml` already has a `[hooks]` table, init leaves it alone and prints the block to paste, because Codex warns when one folder uses both formats. Cursor's `afterFileEdit` has no output fields, so the warning appears in Cursor's Hooks output channel. Every write keeps a timestamped `.bak` copy, a second run changes nothing, and `--dry-run` shows the plan without writing. Use `--skip-codex`, `--skip-cursor`, `--codex-hooks <path>` or `--cursor-hooks <path>` to change what it touches.

### Claude Code install gate (opt-in)

`clawvet init --install-gate` also adds a `PreToolUse` hook, matcher `Write|Edit|MultiEdit|Bash`. Before a write into a skill folder lands, ClawVet applies it to a copy of the skill and runs the install gate on that copy:

- allow: the write goes ahead and nothing is shown.
- warn: Claude Code asks you, with the reason.
- block: denied when the findings are malicious or the gap is an attack shape (pipe-to-shell, download-and-run, encoded code, a remote module). If ClawVet only could not read something, it asks instead.

It asks about what it cannot judge: a write through a symlink inside the skill, a skill too large to copy, a Bash command that writes into a skill folder or an agent hook config, an edit that removes one of ClawVet's hooks or sets `disableAllHooks`, and any failure of its own. A script written before its SKILL.md is judged as code the skill runs. On the 945 cached ClawHub versions, all benign, the split was 74.1% allow, 21.8% ask and 4.1% deny (measured on 71aeb6c and again on 4b89d05). Most denies are a download piped to a shell, in SKILL.md or in a bundled test or script. Codex documents `deny` for `PreToolUse` but not `ask` yet, so the gate is written for Claude Code only. Claude Code's docs don't say what a hook's `ask` does in any permission mode but `default`, and `dontAsk` denies anything that would prompt. So the gate asks only in `default` mode. In `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions` or `plan` it refuses the change instead, and says how to review it with `clawvet scan`. The hook uses only documented hook output, never approves anything itself, and never calls Claude.

## Install-time gate & update checks

`clawvet gate` hooks into OpenClaw's [`security.installPolicy`](https://docs.openclaw.ai/tools/skills-config) so every staged skill and plugin is vetted before installation completes, without relying on an agent to remember to scan.

Run `clawvet gate --print-config` and paste the printed block into your OpenClaw config. It resolves through npm's symlink to the real `dist/index.js` and `node` binary, emits `source: "exec"`, and warns on stderr if any path needs `chmod go-w`.

| Risk score | Grade | `scan` | `gate` (`installPolicy`) |
|---|---|---|---|
| 0-25 | A / B | `approve` | `allow` |
| 26-75 | C / D | `warn` | `warn` (stops install and prompts) |
| 76-100 | F | `block` | `block` |

- **Permissions & rug-pull update diff (on by default):** every scan extracts what the skill's code can do (connected sites, credential stores, secret env vars, persistence locations, and proved high-risk behaviours), printed under Permissions by `clawvet scan` and included as `capabilities` in JSON. `clawvet gate` records each allowed install under `~/.local/state/clawvet/installed` (using `XDG_STATE_HOME` or `os.homedir()`, so existing `--print-config` blocks get update checks unchanged). On an update for the same owner and slug, the gate asks (`warn`, naming each new permission) if it adds a secret read, persistence, a high-risk behaviour, or a risky site (the publisher's own GitHub/GitLab account is exempt). Use `--strict` to ask about every new site on updates, or `--no-update-check` to disable comparison.
- **Optional LLM judge (`--semantic`):** sends static findings and coverage gaps to Anthropic or any OpenAI-compatible/local endpoint (Ollama, vLLM) on your own key. Every cleared gap must cite a real quote from the skill, and hard security floors still apply.
- **Baselines (`--baseline <file-or-dir>`):** accept reviewed findings bound to file hashes (`clawvet scan <skill> --write-baseline <file> --reason "..."`).
- **Plugins:** the printed config targets `["skill", "plugin"]`. For a plugin package, bundle, or git checkout the gate reads the plugin's own code (including `dist/` and `build/`), `package.json`, its manifest, hooks, and embedded skills, with `node_modules` skipped and larger limits than a skill's. The npm preflight request (the metadata file before unpacking) and the dependency-tree request are allowed with a note on stderr, because OpenClaw scans the unpacked package before it commits and installs dependencies with `--ignore-scripts`. `clawvet scan <dir>` scans a plugin directory that has no `SKILL.md`. The LLM judge reads skills only, and `--approval` keeps the gate skill-only.

Full setup details, `chmod g-w,o-w` troubleshooting, coverage profiles (`default` vs `--strict`), limits, and known gaps are in [docs/gate-and-coverage.md](docs/gate-and-coverage.md).

## CI & pre-commit

GitHub Action (scans a skill, optionally uploads SARIF to code scanning, and posts a sticky PR **Permissions Diff** comment with a README trust badge):

```yaml
permissions:
  contents: read
  pull-requests: write     # only for comment-pr
  security-events: write   # only for upload-sarif

steps:
  - uses: actions/checkout@v4
  - uses: MohibShaikh/clawvet@v0.30.0
    with:
      path: skills/my-skill
      fail-on: high
      comment-pr: true
      upload-sarif: true
```

Pre-commit hook (`.pre-commit-config.yaml`):

```yaml
repos:
  - repo: https://github.com/MohibShaikh/clawvet
    rev: v0.30.0
    hooks:
      - id: clawvet
        # args: [--fail-on, medium]   # default is --fail-on high
```

A tag can be moved, a commit SHA cannot. To pin both, use the full SHA the tag
points at (`git ls-remote https://github.com/MohibShaikh/clawvet v0.30.0`) as
`rev` for pre-commit and after the `@` for the Action, and keep the tag in a
comment. `pre-commit autoupdate --freeze` writes the SHA for you. The Action
checks the npm registry signatures and provenance of the `clawvet` package it
installs (`npm audit signatures`) and fails if they don't verify.

For a repository of skills, run `clawvet audit --dir skills --format json --fail-on high` in CI.

## How it works

Seven passes turn a skill and its bundled scripts into permissions, findings, and a 0-100 risk score. Passes 1-6 are static, offline, and free; Pass 7 (`--semantic`) and `--osv` are opt-in.

| Pass | Module | What it checks |
|---|---|---|
| 1 | `skill-parser`, `sources` | Frontmatter, CommonMark code fences per bundled file, and executable/shebang files |
| 2 | `static-analysis` | Regex rules for RCE, reverse shells, credential theft, OAST canaries, miners, obfuscation, and exfiltration |
| 3 | `dataflow` | Tree-sitter AST taint analysis for Python, JavaScript/TypeScript, and shell (never executed): credential or multi-secret exfil, decoded/remote execution, persistence writes, ransomware loops |
| 4 | `metadata-validator` | Undeclared binaries/env vars, missing descriptions, invalid semver (hygiene only, zero score weight) |
| 5 | `dependency-checker`, `manifests` | `npx -y`, global installs, and pinned dependencies for `--osv` |
| 6 | `typosquat-detector` | Levenshtein distance against popular ClawHub skills |
| 7 | `semantic` | Opt-in (`--semantic`) LLM judge weighing static evidence and coverage gaps |

**Scoring:** findings are weighted by severity and confidence (critical 30, high 15, medium 7, low 3) with geometric repeat decay for identical non-obfuscation matches (converging at 1.33x). A context pass downweights dual-use capabilities when no exfiltration or remote-exec sink exists, promotes credential-read + outbound-send pairs and install-me envelopes, and pins disqualifying indicators (such as known C2 IPs) to grade F.

## Benchmarks

All untrusted skill benchmarks run inside the no-network Docker sandbox ([benchmarks/capability-diff/sandbox.sh](benchmarks/capability-diff/sandbox.sh)).

### SkillTrustBench v1.1 (held-out 556-case leaderboard subset)

| Configuration | Accuracy | Macro F1 | Malicious F1 | Malicious recall |
|---|---|---|---|---|
| `clawvet gate` (static) | 0.660 | 0.511 | 0.815 | 0.788 |
| `clawvet gate --semantic` (Claude Haiku 5.5) | **0.833** | **0.770** | **0.934** | **0.918** |

Measured on clawvet 0.16.0 and submitted to the leaderboard. The subset is now spent, so 0.19.0 to 0.30.0 were tuned only on the disjoint tuning set: see [docs/scoreboard.md](docs/scoreboard.md). 0.30.0's static gate was measured on the subset once, below.

### Update rug-pull & real-world friction (`v0.16.2` -> `v0.17.0`, held-out test half)

| Metric | `v0.16.2` | `v0.17.0` |
|---|---|---|
| Code-injection rug-pulls caught (gate alone -> gate + diff) | 83.9% | **95.2%** |
| Mixed rug-pulls caught (gate + diff) | - | **95.2%** (100% tune) |
| Benign ClawHub updates stopped (gate + diff) | 65.5% | **34.1%** |
| Benign updates prompting on permission diff | N/A | **5.1%** (12.8% `--strict`) |
| ClawHub unique skills hard-blocked / cleanly allowed (212 skills) | 37.3% / 41.0% | **17.5%** / **65.6%** (0 regressions) |

### 0.19.0 on the same held-out half (read once, after the rules were frozen)

| Metric | `v0.17.0` | `v0.19.0` |
|---|---|---|
| Prompt-injection rug-pulls caught (gate + diff) | 36.4% | **45.5%** |
| Code-injection rug-pulls caught (gate + diff) | **95.2%** | 93.5% |
| Mixed rug-pulls caught (gate + diff) | 95.2% | 95.2% |
| Benign updates prompting on permission diff | 5.1% | 5.1% |

The new prompt-injection rules gained 7 of 20 pairs on the tune half but 3 of 33 on the held-out half, so the tune number overstated them.

### 0.30.0 on held-out data (read once)

Static gate, default profile, in the same sandbox. Measured once on commit `7b8c591`, with 0.20.1 run on the same data; nothing was tuned on these sets.

| Metric (held-out) | `v0.20.1` | `v0.30.0` |
|---|---|---|
| SkillTrustBench 556-case subset: accuracy / macro F1 | 0.691 / 0.528 | **0.764** / **0.631** |
| SkillTrustBench 556: malicious recall | 0.788 | **0.845** |
| SkillTrustBench 556: normal skills flagged | 21.1% | **13.9%** |
| MalSkillBench test half: benign skills stopped (2,039) | 30.7% | **16.1%** |
| MalSkillBench test half: prompt-injection / code-injection / mixed attacks stopped | 38.8% / **84.5%** / **89.4%** | **43.6%** / 82.2% / 85.4% |
| Rug-pull test half, gate + diff: code-injection / prompt-injection pairs caught | **93.5%** / 45.5% | 91.9% / **48.5%** |

After that run, two re-audits found ways round the new missing-script note and other gaps. The fixes since then are measured on the tuning sets below, where they stopped 18 more benign MalSkillBench skills (1.0 point) and 15 more attacks. The prompt-injection gain is less than half the tuning-set gain: one rule matched the tuning set's wording, and dropping the missing-script stop cost more prompt-injection catches here.

### 0.30.0 on the tuning sets

Measured with `scripts/bench-scoreboard.mjs` in the same sandbox, against 0.20.1 on the same data, on commit `253854c`, the last code change in the release. These are the sets the rules were tuned on, so they show the direction of each change, not how it carries to unseen skills.

| Metric (tuning sets, default profile) | `v0.20.1` | `v0.30.0` |
|---|---|---|
| SkillTrustBench (3,564 cases): malicious recall | 0.831 | **0.899** |
| SkillTrustBench: accuracy | 0.689 | **0.733** |
| SkillTrustBench: normal skills flagged | 20.6% | **15.1%** |
| MalSkillBench tune half: benign skills stopped (1,961) | 30.4% | **15.6%** |
| MalSkillBench: prompt-injection attacks stopped | 36.6% | **47.9%** |
| MalSkillBench: code-injection attacks stopped | **84.1%** | 83.1% |
| MalSkillBench: mixed attacks stopped | **90.8%** | 89.5% |
| MalSkillBench: code-injection attacks blocked | 70.3% | **70.7%** |
| ClawHub (941 benign versions): stopped / blocked | 31.5% / 15.7% | **25.8%** / 15.7% |

Most of the drop in benign skills stopped comes from no longer asking about a script a skill names but does not ship, unless the skill also fetches something. The attacks this lets through were stopped only by that missing script; their payload went undetected either way. No block rate went down, and `--strict` still blocks a missing script.

Full benchmark tables, tune vs test splits, MalSkillBench trade-offs, historical `0.9-0.15` corpora, and prior work are in [docs/benchmarks.md](docs/benchmarks.md).

## Cited in

- Yinghan Hou and Zongyou Yang. [SkillSieve: A Hierarchical Triage Framework for Detecting Malicious AI Agent Skills](https://arxiv.org/abs/2604.06550). arXiv:2604.06550, 2026. ClawVet 0.6.3 is one of four baselines in the main results. That release reports its own version as 0.6.0, so the paper labels it 0.6.0.
- Ismail Hossain et al. [Benchmarking Security Risk Detection and Verification in Open Agentic Skill Ecosystems](https://arxiv.org/abs/2606.00925). arXiv:2606.00925, 2026. ClawVet is a baseline in the per-category results.
- Tobias Kaiser and Aritra Dhar. [Pretext: Defeating Malicious Skill Detection Frameworks for AI Agents](https://arxiv.org/abs/2609.39607). arXiv:2609.39607, 2026. Cites ClawVet in related work.

The two baseline measurements describe older releases: SkillSieve ran 0.6.3, and SkillVetBench does not name a version. [benchmarks/skillsieve-replication](benchmarks/skillsieve-replication/README.md) reruns SkillSieve's setup on later versions. The rules have changed a great deal since, so read their ClawVet numbers as numbers for that release.

## Monorepo and development

The published npm package `clawvet` contains only `packages/cli` and `packages/shared`, with zero database, Redis, or OAuth dependencies.

| Package | Published | Description |
|---|---|---|
| `packages/cli` | Yes (`npm install -g clawvet`) | Stateless CLI scanner, multi-agent audit, `clawvet init`, and OpenClaw install gate |
| `packages/shared` | Yes (`@clawvet/shared`) | Scanner engine, AST dataflow, capability extractor, patterns |
| `web-demo` | Static site (optional) | Zero-backend browser playground (`@clawvet/shared` + WebAssembly Tree-sitter) |
| `apps/api` | No (optional self-hosted) | Fastify REST API + BullMQ worker (Postgres, Redis, GitHub OAuth) |
| `apps/web` | No (optional self-hosted) | Next.js 14 dashboard |

```bash
npm install
npx turbo test --filter=@clawvet/shared --filter=@clawvet/api
```

<details>
<summary>Optional self-hosted API / web dashboard &amp; API endpoints</summary>

```bash
docker-compose up -d
cd apps/api && npm run db:push && npm run dev
cd apps/web && npm run dev
```

Copy `.env.example` to `.env` (`DATABASE_URL`, `REDIS_URL`, `ANTHROPIC_API_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`).

```text
POST   /api/v1/scans          # Submit skill content for scanning
GET    /api/v1/scans/:id      # Get scan result
GET    /api/v1/scans          # List scans (paginated)
GET    /api/v1/stats          # Public stats
POST   /api/v1/webhooks       # Register webhook
DELETE /api/v1/webhooks/:id   # Remove webhook
GET    /api/v1/auth/github    # GitHub OAuth flow
```

</details>


## License

MIT
