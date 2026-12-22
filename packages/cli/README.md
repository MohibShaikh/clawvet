# ClawVet

[![CI](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml/badge.svg)](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/clawvet)](https://www.npmjs.com/package/clawvet)
[![npm downloads](https://img.shields.io/npm/dw/clawvet)](https://www.npmjs.com/package/clawvet)
[![Live Playground](https://img.shields.io/badge/playground-clawvet.vercel.app-09090b)](https://clawvet.vercel.app/)

ClawVet checks AI agent skills before you install them. It reads the skill and its scripts, looks for password theft, hidden instructions, code that takes over your machine and similar tricks, and gives you a grade.

It works with OpenClaw, Claude Code, Codex, Cursor, Windsurf and Gemini CLI. It runs on your computer and uploads nothing unless you turn on an online check.

**[Try it in your browser](https://clawvet.vercel.app/)**, no install needed.

![ClawVet demo](https://raw.githubusercontent.com/MohibShaikh/clawvet/master/clawvet-demo.gif)

## Quick start

```bash
npm install -g clawvet        # install
clawvet scan ./my-skill/      # check one skill
clawvet audit --summary       # check everything already on your machine
```

To check a skill from ClawHub before you install it, run `clawvet scan weather-forecast --remote`.

## What the result means

| Grade | Risk score | What the install gate does |
|---|---|---|
| A or B | 0 to 25 | Allows it |
| C or D | 26 to 75 | Stops and asks you |
| F | 76 to 100 | Blocks it |

Some findings, such as a reverse shell, block a skill whatever its grade. The gate also asks or blocks when it can't read part of a skill. A good grade means a low score. A B can still carry a serious finding, so read what the scan lists. Even an A with no findings is not proof that a skill is safe.

## Check new skills automatically

```bash
clawvet init --dry-run        # see what it would change
clawvet init                  # set it up
```

For OpenClaw, this checks every skill and plugin before it installs. If an update asks for new access, such as reading a secret, it asks you first. For Claude Code, Codex and Cursor, it warns you when the agent writes a risky skill, rule or config file. Codex won't run the new hook until you approve it with `/hooks`.

Claude Code can also stop a risky skill before it is written. Add `--install-gate` to turn that on.

## Optional online checks

- `--semantic` asks an AI model to review what the scan found. You bring your own key, or point it at a local model.
- `--osv` looks up the skill's pinned dependencies on [OSV.dev](https://osv.dev).

## How well it works

The 0.30.0 install gate with the offline scan only, measured once on skills we did not tune on. The run used commit `7b8c591`, so fixes made between that commit and the release are not in these numbers.

| Test | Result |
|---|---|
| Malicious skills caught (SkillTrustBench, 556 skills) | 84.5% |
| Normal skills flagged by mistake (same test) | 13.9% |
| Attacks hidden in code stopped (MalSkillBench) | 82.2% |
| Attacks hidden in plain instructions stopped (MalSkillBench) | 43.6% |

Attacks written as plain instructions are the weak spot. `--semantic` is there to help with skills the offline scan can't settle. With Claude Haiku 5.5 it caught 91.8% of the malicious skills in the first test, against 78.8% without it. We measured that pair on 0.16.0 and have not repeated it since.

[All benchmarks](https://github.com/MohibShaikh/clawvet/blob/master/docs/benchmarks.md) has the older versions, the tuning sets and what got worse.

## Use it in CI

GitHub Action:

```yaml
permissions:
  contents: read
  pull-requests: write     # only for comment-pr
  security-events: write   # only for upload-sarif

steps:
  - uses: actions/checkout@v4
  - uses: MohibShaikh/clawvet@v0.30.2
    with:
      path: skills/my-skill
      fail-on: high
      comment-pr: true
      upload-sarif: true
```

Pre-commit, in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/MohibShaikh/clawvet
    rev: v0.30.2
    hooks:
      - id: clawvet
        # args: [--fail-on, medium]   # default is --fail-on high
```

If your repository holds many skills, run `clawvet audit --dir skills --format json --fail-on high`. [Pinning by commit](https://github.com/MohibShaikh/clawvet/blob/master/docs/ci.md) covers locking the Action to an exact version.

## More

- [What audit reads and init changes](https://github.com/MohibShaikh/clawvet/blob/master/docs/audit-and-init.md)
- [Install gate setup, options and known gaps](https://github.com/MohibShaikh/clawvet/blob/master/docs/gate-and-coverage.md)
- [JSON output and exit codes](https://github.com/MohibShaikh/clawvet/blob/master/docs/json-schema.md)
- [How a scan works, and how to build ClawVet](https://github.com/MohibShaikh/clawvet/blob/master/docs/development.md)
- [Run ClawVet as a ClawScan scanner](https://github.com/MohibShaikh/clawvet/blob/master/integrations/clawscan/README.md)
- [Papers that cite ClawVet](https://github.com/MohibShaikh/clawvet/blob/master/docs/benchmarks.md#papers-that-cite-clawvet)

Install ClawVet globally instead of using `npx clawvet`. `npx` can run a different version each time, and clearing its cache breaks the install gate. To update, run `npm update -g clawvet`.

ClawVet is an independent project. It is not affiliated with Anthropic, OpenClaw or ClawHub.

## License

MIT
