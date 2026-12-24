# Install-Time Gate and Inspection Coverage

Reference documentation for `clawvet gate` (`security.installPolicy`), setup troubleshooting, coverage profiles, limits, and known gaps.

## Setting up `clawvet gate`

`clawvet gate` hooks into OpenClaw's [`security.installPolicy`](https://docs.openclaw.ai/tools/skills-config). OpenClaw stages the source, writes install metadata to stdin, and reads one JSON verdict from stdout before completing the install. It runs whether or not an agent remembers to scan.

Install `clawvet` globally once, then print a ready-to-paste config block:

```bash
npm install -g clawvet
clawvet gate --print-config
```

Do not use `npx clawvet gate --print-config`. The config embeds resolved paths, and `npx` resolves them into its cache (`~/.npm/_npx/...`). A cache cleanup later removes the executable the config points at, causing every install to fail closed until you paste the config again. A global install is permanent.

Use the printed block rather than writing paths by hand. OpenClaw requires the policy command and any interpreter script argument to be regular files, and rejects symlinks. `npm i -g clawvet` installs a symlink into `bin/`, so pointing `installPolicy` at `which clawvet` fails. `--print-config` resolves through to the real `dist/index.js`, invokes it via an absolute `node` path, and includes the `source: "exec"` field OpenClaw's config validation requires.

### Directory permissions troubleshooting

OpenClaw refuses to execute the policy through group- or world-writable paths. The resolved `node` and `dist/index.js`, and every parent directory above them, must not be writable by group or others. A launcher-managed Node installation such as `~/.local/share/fnm/node-versions/<version>` is commonly group-writable and triggers `... exec.command parent directory permissions are too open`.

`clawvet gate --print-config` checks these paths automatically and prints any writable directories plus the exact `chmod go-w` command to stderr (keeping stdout pure JSON). You can also fix a path named in an OpenClaw error directly:

```bash
chmod g-w,o-w "/path/from/the/error"
# For example, an fnm-managed node:
chmod g-w,o-w ~/.local/share/fnm/node-versions/v22.17.1
```

### Node versions and targets

- **Node versions:** OpenClaw runs `clawvet` with the absolute `node` path in the printed block (the Node that ran `--print-config`), which can differ from the Node running OpenClaw. OpenClaw 2026.11.5 requires Node 24.16+; `clawvet` requires Node `>=22.0.0`.
- **Targets:** `targets` is `["skill", "plugin"]`. A skill target that stages no `SKILL.md` is blocked, and a plugin target that stages no plugin manifest is blocked. With `--approval`, the printed block targets `["skill"]` only, because an approval binds to a skill's `SKILL.md` and no plugin can carry one; a plugin request that reaches a gate running with `--approval` is blocked. See [Plugins](#plugins).
- **Removing the gate:** set `security.installPolicy.enabled` to `false` or delete the block, then run `npm uninstall -g clawvet`.

## Verdicts, thresholds, and flags

| Risk score | Grade | ClawVet | `installPolicy` |
|---|---|---|---|
| 0-25 | A / B | `approve` | `allow` |
| 26-75 | C / D | `warn` | `warn` |
| 76-100 | F | `block` | `block` |

A `warn` is not a pass. OpenClaw stops the install before commit: interactive CLI installs prompt for confirmation, and Gateway-backed or automatic installs stay blocked without an operator-confirmation path.

- **`--block-at <score>`:** moves the score blocking line (default `76`). ClawHavoc fixtures score 28-36, below that line, but their download-and-execute instructions block under either profile regardless of score. `--block-at 26` denies anything scoring 26+, at the cost of blocking dual-use skills. Any `disqualifying` finding (such as a known C2 address) blocks at any threshold.
- **Update permission checks (on by default):** every scan extracts permissions (connected sites, credential stores, secret env vars, persistence locations, and proved high-risk behaviours), printed under Permissions by `clawvet scan` and included as `capabilities` in JSON. `clawvet gate` records what each allowed install could do under `~/.local/state/clawvet/installed` (using `XDG_STATE_HOME` when set, otherwise `os.homedir()`, so existing `--print-config` blocks work without changing `passEnv`). When OpenClaw stages an update for the same owner and slug (for a plugin, the same plugin id), the gate asks (`warn`, naming each new permission) if the update adds a secret read, persistence, a high-risk behaviour, or a risky site (raw IP, tunnel, request bin, paste/file drop, abuse-prone TLD, or a code host under another owner; the publisher's own GitHub/GitLab account is exempt). `--strict` asks about every new site on updates, and `--no-update-check` disables the comparison. The check never relaxes a `block` or `warn` to `allow`, and any ledger read/write error leaves the verdict unchanged.
- **LLM judge (`--semantic`):** static and offline by default. Print the config with `--semantic` to add the LLM judge; the printed block lists key variables under `passEnv` because OpenClaw starts the policy with an empty environment (keys stay in the gateway environment). ClawVet sends static findings and coverage gaps as evidence; the judge gives one verdict for the whole skill. Floors that no judge verdict can lower: unreadable content blocks, code downloaded and run asks (npm packages, `npx` and imports from an npm CDN are left to the judge), a PDF or image the scanner asks about still asks, disqualifying indicators block, and anything static findings alone would block at least asks. If the judge times out or has no key, the static verdict stands and an `allow` becomes a `warn` (set `--semantic-on-error ignore` to keep the static verdict; with the narrow judge, a skill over 60,000 characters still asks). `--strict` keeps static coverage rules. `scan --semantic` uses the same judge and floors, adding a `semantic` field to JSON output.
- **Baselines (`--baseline <file-or-dir>`):** accepts reviewed findings, each bound to the SHA-256 hash of the file it came from so editing that file restores the finding. Baselines inside the skill directory, disqualifying findings, and unpinnable gaps (such as runtime-downloaded code) are refused. Write one with `clawvet scan <skill> --write-baseline <file> --reason "..."`.
- **Fail-closed:** any malformed payload, unreadable staged path, or scanner error returns `block` with a reason rather than a bare non-zero exit.

## Inspection coverage

Local folder and direct `SKILL.md` scans follow recognized file references recursively through the skill directory, including references inside helpers. JSON reports include `coverage.complete`, inspected file/line ranges, and any coverage issues.

Reference discovery is static: it recognizes filenames, concrete interpreter/script paths, and local Markdown links. Skill-root placeholders (`{baseDir}/`, `$SKILL_DIR/`, `<skill-dir>/`), `$(dirname "$0")` / idiomatic `$SCRIPT_DIR` paths, and nested monorepo skill paths (`skills/.../<name>/...`) resolve to the bundle so the underlying scripts are inspected. Literal inline commands are inspected up to four nested levels; exceeding that limit fails coverage.

Markdown prose is not treated as shell. Outside a fence, only inline code and lines starting with a recognized command (optionally after an imperative such as "Run") are read as commands. Fences are read by language: shell fences as shell, text/data fences like prose, and unlabelled or other code fences with both shell and code-loading rules so a fence label cannot hide commands. Standalone JSON, YAML, and TOML files are read as data rather than shell, HTML files use code rules, and lines starting with `|` are treated as table rows.

### Coverage profiles

- **Default profile:** blocks on clear evidence that code is hidden, swapped, or fetched and run: a downloaded file that is later executed or followed, instructions to download and run code, `curl | sh` from any host other than an exact trusted vendor installer (`astral.sh`, `sh.rustup.rs`, `get.docker.com`, etc.), encoded or remote execution, `eval` or process calls on unresolved arguments, package installs from a bare IP address (`untrusted-package-source`), and anything ClawVet could not read. These ask instead in `gate`, which stops the install and says what to check:
  - a path leading outside the skill (`escape`), or a missing file named by a home or absolute path (`missing-file`);
  - a script the skill names but does not ship, when the skill also downloads something that is not plain data (`downloaded-missing-script`);
  - packages installed over plain `http` from a named host (`plain-http-package-source`);
  - code the dataflow pass did not finish reading (`dataflow-truncated`);
  - setup instructions hosted outside the skill (`remote-instructions`);
  - a blocking command quoted in a changelog (`changelog-command`).

  Since 0.30.0, a script the skill names but does not ship is quiet in `gate` when nothing in the skill downloads one (`missing-script`), because nothing in the bundle can run it. `scan`, `audit`, and badges still fail coverage on it, so CI fails until it is fixed or baselined. Other gaps (such as `npx` runtime package fetches, computed commands, unused downloads, or outside documents) stay quiet in the default gate profile and remain listed in `coverage`.
- **`--strict` profile:** blocks every gap in inspection, asks about reviewable ones, and asks about every new site on updates. Registry installs such as `pip install requests` are not a coverage gap under either profile; the dependency checker scores package names. Measurements of both profiles are in [benchmarks/gate-eval](../benchmarks/gate-eval/).

### Downloads, limits, and known gaps

- **Offline guarantee:** the gate never executes a skill or downloads dependencies. To resolve coverage failures, stage dependencies locally, use literal paths, and remove runtime downloads. A clean bundled copy does not clear a runtime download written over it. Ordinary API data requests do not fail coverage.
- **Download correlation:** downloads via `curl`, `wget`, PowerShell, or Python `urlretrieve`, and scripts that combine network reads (`requests`, `httpx`, `urlopen`, `fetch`, `axios`) with literal file writes, are correlated with later execution, imports, or instruction use (including instruction files such as `notes.txt`). These are bounded syntax checks, not general dataflow analysis of arbitrary programs.
- **Dataflow limit:** the dataflow pass stops after a fixed number of steps, so the same skill gives the same answer on a slow or a fast machine. A 5 s limit is a backstop for a stalled host. Plugins have a 2 s limit.
- **Large skills and the judge:** `--semantic` sends the judge 60,000 characters at a time, in up to 10 requests that run together (a reply that cannot be read is asked for once more), so it reads about 580,000 characters. The worst part decides. Text past that is not judged. The static decision stands there, and an injection the static rules miss is allowed. The narrow judge asks instead. The experimental contract judge still reads excerpts of a skill over 60,000 characters.
- **The narrow judge:** `CLAWVET_SEMANTIC_MODE=narrow` stops an install only for hostile behaviour it can quote. Other points are notes, unless the static findings alone would block, and then the gate asks. It asks fewer questions and misses more attacks: 31 of 100 malicious skills against 7 for the default judge ([numbers](benchmarks.md)). It also reads text files nothing in the skill mentions.
- **What the narrow judge cannot clear:** the gate asks about a file that names keys, logins or saved chats belonging to something else and also sends data out, a change to the agent's settings or memory in your home folder, a skill that runs `git pull` on itself, an instruction to follow a `.md` or `.txt` page on another site (a short list of vendor documentation sites is exempt), and compiled Python. These are word checks, so a determined author can still phrase around them. A package run with `npx` or `uvx` is left to the judge, and a harmless one can be swapped later.
- **What clears a gap:** where the static findings would block, the judge has to quote the code a finding or gap points at, or text within 5 lines of it. A file name or a sentence from elsewhere in the skill clears nothing. Where they would only ask, the narrow judge needs no quote: it has read the whole skill and found nothing hostile, and the checks above still apply.
- **Known gap:** prose that instructs the agent to fetch a web page and follow its instructions with no file in between is not statically detected (separating it from ordinary setup docs like "follow the instructions at `<url>` to get an API key" requires semantic understanding; use `--semantic` or review external links manually).
- **`scan --remote`:** downloads the whole bundle and scans it like a local folder, so a complete bundle can pass. The target is a ClawHub name (`clawvet`, or `owner/clawvet` to pick a publisher) or a GitHub URL (`https://github.com/<owner>/<repo>`, optionally `/tree/<ref>/<path>`). For a ClawHub name ClawVet asks `/api/v1/skills/<slug>/install` where the bundle lives, as `openclaw skills install` does, then downloads the ClawHub zip or the commit-pinned GitHub zip it names. The zip goes into a private temp folder (mode 0700) that is removed when the scan ends, including on an error or Ctrl-C. Every entry is checked before anything is written: absolute paths, `..`, backslashes, paths that leave the folder after normalisation, symlinks, device files, encrypted entries, and duplicate names (compared case-insensitively) refuse the whole archive. ZIP has no hardlink entry type, so a hardlink arrives as an ordinary file. Limits: 32 MiB download, 1,024 extracted entries (20,000 in the archive), 32 MiB uncompressed in total, 8 MiB per file, a 200x compression ratio for files over 64 KiB, 30 seconds per API call and 120 seconds for the download. A failed download, a malformed archive, or a broken limit exits 2 with nothing on stdout: ClawVet refused the archive before inspecting any of it, so there is no partial report to read, and a partial one would look like a result. Once extracted, the normal limits below apply, and a gap there is a failed coverage result (exit 1) as for any local folder. `--baseline` works as for a local folder: each entry binds to the hash of the downloaded file it came from.
- **Enforcement on incomplete coverage:** a blocking coverage gap returns `block` regardless of `--block-at`. Local scans return `status: "failed"`, `recommendation: "block"`, and exit 1; audits exit nonzero; badges are not generated. `review` and `approve` always enforce `--strict`.
- **Limits:** 256 KiB per inspected file (including the manifest), 2 MiB total inspected content, 1,024 directory entries, and 16 nested directory levels. Symlinks, special files, and referenced binary or invalid UTF-8 files fail coverage. Keep the staged directory unchanged while inspection runs. Plugins have larger limits, listed under [Plugins](#plugins).
- **Scope note:** complete coverage means recognized references were inspected within these limits; obfuscated or unsupported runtime loading can still evade static checks, and complete coverage does not certify a skill as safe. `watch` monitors file changes; install-time enforcement requires `gate`.

## Plugins

OpenClaw sends plugin installs to the same `security.installPolicy` hook with `targetType: "plugin"` and a `plugin` object (`contentType`, `pluginId`, and for packages `packageName` and `extensions`). The request builders are in OpenClaw 2026.11.6 `dist/install-security-scan.runtime-DfJP8qAt.mjs:452-592`. One install can reach the gate up to three times, and the gate treats each shape differently:

| Request | What OpenClaw sends | What the gate does |
|---|---|---|
| Package or bundle | The unpacked plugin directory (`origin.type` `plugin-package` or `plugin-bundle`, `contentType` `package` or `bundle`) | Scans it |
| Git checkout | The cloned directory before `npm install` (`origin.type` `plugin-git`) | Scans it; the update check waits for the package request that follows |
| npm preflight | A single file (`sourcePathKind: "file"`, `origin.type` `plugin-npm`): the resolved npm metadata, or the packed tarball for `npm-pack:` | Allows it with a note on stderr |
| Dependency tree | The dependency root after install, `node_modules` included (`contentType: "dependency-tree"`) | Allows it with a note on stderr |
| Anything else | A single file from another source, an unknown `contentType`, or a directory with no plugin manifest | Blocks |

The npm preflight is allowed because every caller goes on to unpack the package into a staging root and send it as a package request before anything is committed (`dist/install-DP0C0UDZ.mjs:241-262`, then `:530-543` and `:95-118`). A block on that second request stops the install. The dependency tree is allowed because third-party dependencies are out of scope, as they are for ClawScan's plugin adapter; OpenClaw installs them with `--ignore-scripts` (`dist/install-package-dir-CRNi-pCK.mjs:52-59`), so none of them ran, and OpenClaw only sends the tree after the plugin's own code passed (`dist/install-DP0C0UDZ.mjs:165-200` and `:1209-1228`). A malicious dependency that the plugin imports at run time is not caught here.

### What is inspected

ClawVet detects the plugin format the way OpenClaw does (`dist/bundle-manifest-DW7yl7A0.mjs:222-246`, `docs/plugins/bundles.md:363-370`): a `package.json` with `openclaw.extensions`, then the `.codex-plugin/`, `.cursor-plugin/` and `.claude-plugin/` manifests, then `openclaw.plugin.json`, then an Agent Plugins `plugin.json`, then the manifestless Claude layout (`skills/`, `commands/`, `agents/`, `hooks/hooks.json`, `.mcp.json`, `.lsp.json`, `settings.json`). A `package.json` with `openclaw.hooks` is a hook pack.

It always reads `package.json`, every manifest and config file, the declared entries (`extensions`, `runtimeExtensions`, `setupEntry`, `runtimeSetupEntry`, hook pack directories, and bundle component paths), all code including `dist/` and `build/` output, hooks (`HOOK.md` and `handler.*`), and the Markdown OpenClaw loads as prompt content: embedded `skills/*/SKILL.md` and their references, `commands/`, `agents/`, `output-styles/`, and the Cursor roots. It skips `node_modules` and `.git`. Source maps, type declarations, and media are not read unless something runs them. A symlink to a file inside the plugin is read through its target; a symlink that leaves the plugin or points into `node_modules` blocks.

### Plugin rules

The coverage rules were written for skills, where an agent follows instructions. A plugin runs inside the gateway with Node's full privileges, so the gate applies the skill rules to prompt content and to shell or Python scripts, and these rules to the plugin's own JavaScript and TypeScript:

- **`plugin-process`.** A program started with a computed command. Quiet under the default profile, asks under `--strict`.
- **`plugin-eval`.** Code evaluated at run time. Asks under the default profile.
- **`plugin-fetch-run`.** An installer or script downloaded and run. Asks under the default profile.
- **`plugin-docs` and `plugin-reference`.** A gap found in documentation OpenClaw never loads, in a path `package.json` names, or in an absolute path held as a string in code. Quiet under the default profile.

A relative import that leaves the plugin still asks (`escape`), and encoded, remote, and downloaded-then-run code still blocks.

The scanner's line rules (for example "OpenClaw config access", "API key reference", "Buffer/atob encoded payload") describe normal work in plugin code. In a plugin's JavaScript, README, and JSON they are reported as `info` findings and do not move the verdict. What decides there is a dataflow-proven flow, a known indicator of compromise, a typosquatted or vulnerable dependency, and critical attack-only rules (exfiltration, mining, system tampering, a reverse shell). Prompt content and scripts are scored as a skill would be. The gate also records two plugin capabilities, an HTTP route served by the gateway (`registerHttpRoute`) and a prompt hook (`before_prompt_build`, `agent_turn_prepare`, `heartbeat_prompt_contribution`), so an update that adds one asks.

### Limits and timing

Plugins get 4 MiB per file, 8 MiB total, 4,096 entries, and 24 directory levels, with `node_modules` and `.git` not counted. Over a limit, the gate blocks. Measured 2026-11-28 in the no-network sandbox: assembly plus the static scan grows linearly at about 0.55 s per MiB of inspected content (8 MiB took 3.4 and 4.5 s on the two largest plugins), the largest single file seen in published plugins was 2.4 MB, and a full `node dist/index.js gate` run on the 3.6 MiB `@openclaw/codex` plugin took 1.6 to 1.9 s. If assembly alone suggests the scan would overrun the timeout on a slower machine, the gate blocks with a reason instead of being killed. The LLM judge reads skills only; under `--semantic`, a plugin gets the static checks.

### Validation

Measured 2026-11-28 with `benchmarks/plugin-eval/evaluate.mts` in the no-network sandbox, default profile, on published npm plugins:

| Sample | Plugins | allow | warn | block | p50 | p95 | max |
|---|---|---|---|---|---|---|---|
| `@openclaw/*` official plugins | 30 | 27 | 3 | 0 | 41 ms | 715 ms | 1,614 ms |
| Community plugins | 31 | 19 | 8 | 4 | 169 ms | 1,087 ms | 1,186 ms |

Times are in-process evaluation, without process start. The three official warns: a root install script that names system paths (`escape`), an install one-liner shown in an error message (`plugin-fetch-run`), and a Python `.eval()` call matched by the "Dynamic code evaluation" line rule. The community blocks: two packages over 8 MiB, one embedded skill with `curl | sh`, and one embedded skill scored F by line rules. A sample of 19 of the 76 plugins bundled inside the OpenClaw package (`dist/extensions/`) all warn, because they import shared host chunks from `../../` and are not standalone packages; the published npm builds above are the installable form.

`clawvet scan <dir>` scans a directory as a plugin when it has no `SKILL.md` and has a plugin manifest. The JSON and SARIF shapes are unchanged except for two fields added to JSON: `target: "plugin"`, and `advisory`, the line-rule findings that did not count toward the score.
