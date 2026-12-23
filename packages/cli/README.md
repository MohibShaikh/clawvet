# ClawVet

[![CI](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml/badge.svg)](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/clawvet)](https://www.npmjs.com/package/clawvet)
[![npm downloads](https://img.shields.io/npm/dw/clawvet)](https://www.npmjs.com/package/clawvet)
[![Live Playground](https://img.shields.io/badge/playground-clawvet.vercel.app-09090b)](https://clawvet.vercel.app/)

ClawVet checks AI agent skills before you install them. It reads the skill and its scripts, looks for password theft, hidden instructions, code that takes over your machine and similar tricks, and tells you what to look at.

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

| Result | What to do |
|---|---|
| Signs of an attack | Don't install it unless you can explain every line the report lists. A build fails on this. |
| Review before installing | Read the parts it lists. ClawVet found something sensitive, or could not check part of the skill. |
| Nothing found | ClawVet found nothing to flag. That is not proof the skill is safe. |

The report also gives a grade from A to F, which only adds up the findings. A skill that sends your keys away in one short script can still score an A, so go by the result.

## Use it in CI

GitHub Action:

```yaml
permissions:
  contents: read
  pull-requests: write     # only for comment-pr
  security-events: write   # only for upload-sarif

steps:
  - uses: actions/checkout@v4
  - uses: MohibShaikh/clawvet@v0.30.3
    with:
      path: skills/my-skill
      comment-pr: true
      upload-sarif: true
```

Pre-commit, in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/MohibShaikh/clawvet
    rev: v0.30.3
    hooks:
      - id: clawvet
        # args: [--fail-on, high]   # default is --fail-on attack
```

The build fails only on signs of an attack. Anything else worth a look shows up in the report and as a warning, and the build passes. Set `fail-on` to `critical`, `high`, `medium` or `low` to fail on any finding at that level, and on anything ClawVet could not check.

If your repository holds many skills, run `clawvet audit --dir skills --format json --fail-on attack`. [Pinning by commit](https://github.com/MohibShaikh/clawvet/blob/master/docs/ci.md) covers locking the Action to an exact version.

## Watch the skills your agents write

```bash
clawvet init --dry-run        # see what it would change
clawvet init                  # set it up
```

For Claude Code, Codex and Cursor, this warns you when the agent writes a risky skill, rule or config file. Codex won't run the new hook until you approve it with `/hooks`.

## Stop risky installs (optional)

`clawvet init --install-gate` goes further. OpenClaw then checks every skill and plugin before it installs, and asks you or refuses when it finds a risk or can't read something. If an update wants new access, such as reading a secret, it asks first. Claude Code gets the same check before a skill is written.

The gate also stops good skills. In our last test it interrupted 25 of 96 published ones, so it suits teams and anyone who wants to be strict. [Setup, options and known gaps](https://github.com/MohibShaikh/clawvet/blob/master/docs/gate-and-coverage.md).

## Optional online checks

- `--semantic` asks an AI model to review what the scan found. You bring your own key, or point it at a local model.
- `--osv` looks up the skill's pinned dependencies on [OSV.dev](https://osv.dev).

## How well it works

What `--fail-on attack` does with the offline scan. We chose the rule on other skills, then measured it once on these:

| Skills | Build fails | Listed for review | Nothing found |
|---|---|---|---|
| 166 published skills | 12.7% | 25.3% | 62.0% |
| 926 malicious skills (SkillTrustBench tuning set) | 79.0% | 19.4% | 1.5% |
| 35 attacks written to look like normal features | 22.9% | 14.3% | 62.9% |

The last row is the weak spot. An attack that reads like a backup or sync feature usually gets past the offline scan. `--semantic` is there for those.

The older numbers below are for the install gate.

The 0.30.0 install gate with the offline scan only, measured once on skills we did not tune on. The run used commit `7b8c591`, so fixes made between that commit and the release are not in these numbers.

| Test | Result |
|---|---|
| Malicious skills caught (SkillTrustBench, 556 skills) | 84.5% |
| Normal skills flagged by mistake (same test) | 13.9% |
| Attacks hidden in code stopped (MalSkillBench) | 82.2% |
| Attacks hidden in plain instructions stopped (MalSkillBench) | 43.6% |

Attacks written as plain instructions are the weak spot. `--semantic` is there to help with skills the offline scan can't settle. With Claude Haiku 5.5 it caught 91.8% of the malicious skills in the first test, against 78.8% without it. We measured that pair on 0.16.0 and have not repeated it since.

[All benchmarks](https://github.com/MohibShaikh/clawvet/blob/master/docs/benchmarks.md) has the older versions, the tuning sets and what got worse.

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
