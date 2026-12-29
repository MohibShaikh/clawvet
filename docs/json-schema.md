# `clawvet scan --format json` output

This is the contract for tools that read `clawvet scan --format json`: CI scripts, ClawScan, and anything else that gates on ClawVet. The machine-readable version is [`clawvet-scan.schema.json`](clawvet-scan.schema.json), a JSON Schema (draft 2020-12). The test `apps/api/test/cli-json-contract.test.ts` validates real CLI output against it.

## Did the scan run?

Read the exit code first.

| Exit | Meaning | stdout |
|---|---|---|
| 0 | The scan ran and passed. | One JSON document. |
| 1 | The scan ran and failed: inspection was incomplete (`status: "failed"`), or a finding reached `--fail-on`. With `--fail-on attack`, only `outcome.level: "attack"` exits 1, unless `--strict` is set: then an incomplete inspection exits 1 too. | One JSON document. |
| 1 | The skill matched a `.clawvetban` entry in the working directory. | Empty. The reason is on stderr. |
| 2 | The scan did not run. Nothing was scanned. | Empty. The reason is on stderr. |

Exit 2 covers:

- bad arguments: an unknown option, an invalid `--format` or `--fail-on` value, a missing target
- a target with neither a `SKILL.md` nor a plugin manifest
- `--semantic` with no judge key, or a judge that fails or replies with something that is not a verdict
- a `--remote` fetch that fails, an invalid `--remote` name, or a downloaded archive that is malformed, unsafe (a path that leaves the folder, a symlink, a duplicate entry) or over a download limit
- a baseline that cannot be read or written, or `--write-baseline` without `--reason`
- an internal error

So the rule for a consumer is short. If stdout parses as JSON, the scan ran and the JSON is the result. If the exit code is 2, the scan did not run, and the run must count as an error, never as clean.

A file inside the skill that cannot be read is not an exit 2. The scan runs, reports the file as a coverage gap, and exits 1 with `status: "failed"`. Under `--fail-on attack` it exits 0 and `outcome.level` is at least `"review"`, unless `--strict` is set.

Before 0.19.0 every one of these cases exited 1. A consumer that treats any non-zero exit as a failure keeps working.

## Top-level fields

All fields below are present on every report unless marked optional.

| Field | Type | Meaning |
|---|---|---|
| `schemaVersion` | integer, `1` | Version of this contract. See "Stability" below. |
| `skillName` | string | Name from the frontmatter, or the folder name when there is none. |
| `skillVersion` | string, optional | Version from the frontmatter. |
| `skillSource` | `"local"`, `"clawhub"` or `"url"` | Where the scanned content came from. The CLI writes `"local"` for a folder or file, `"clawhub"` for `--remote <name>`, and `"url"` for `--remote <github-url>`. |
| `status` | `"complete"` or `"failed"` | Whether ClawVet inspected everything the skill runs. `"failed"` means part of it went uninspected. It does not mean the command failed. |
| `riskScore` | integer, 0 to 100 | Score from the static findings. 76 and above is the block line. |
| `riskGrade` | `"A"` to `"F"` | Grade for `riskScore`. |
| `findingsCount` | object | Number of findings per severity: `critical`, `high`, `medium`, `low`. |
| `findings` | array | One object per finding. See "Findings" below. |
| `recommendation` | `"approve"`, `"warn"` or `"block"` | What to do with the skill. Coverage gaps can raise it past what the score alone says. |
| `verdict` | `"clean"`, `"suspicious"` or `"malicious"` | One label for tools that want a prediction. See "Verdict" below. |
| `prediction` | `"clean"`, `"suspicious"` or `"malicious"` | The install gate's decision as a label. Added in 0.20.0. See "Verdict" below. |
| `outcome` | object | What the report says. `level` is `"attack"` (signs of one), `"review"` (something to read first) or `"clear"` (nothing found, which is not proof the skill is safe). `items` lists what to open first, worst first: every critical and high finding is there, and every key sent over the network, with repeats merged. `notChecked` lists the parts ClawVet could not follow, and `minor` counts the rest. File names and `code` come from the skill, so treat them as untrusted text. |
| `summary` | string, optional | One line of explanation when coverage changed the recommendation. |
| `capabilities` | array, optional | What the skill's code can do: network sites, secret stores, secret env vars, persistence, risky behaviour. Each has `kind`, `value`, and optionally `file`, `line`, `declared`, `severity`, `risky`. |
| `coverage` | object | `complete` (boolean), `files` (every bundled file read, with its line range in the scanned content), `issues` (gaps that leave code uninspected) and `warnings` (reviewable gaps such as dependency installs). Each gap has `path`, `rule`, `reason`, and optionally `line` and `source`. |
| `suppressed` | array, optional | Findings and gaps a `--baseline` accepted, each with its rule, path, reason and `status` (`"suppressed"` or `"expired"`). Present only when a baseline matched something. |
| `target` | `"plugin"`, optional | Present when ClawVet scanned the target as an OpenClaw plugin: a folder with no `SKILL.md` and a plugin manifest. Absent for skills. |
| `advisory` | array, optional | Plugin scans only. Line-rule findings in plugin code, README or JSON, in the same shape as `findings`. They are reported but do not change `riskScore`, `recommendation` or `verdict`. |
| `semantic` | object, optional | `verdict` (`"benign"`, `"suspicious"` or `"malicious"`) and `why` (present under the default profile; omitted under `--strict`). `metrics` is present whenever a judge ran, `--strict` included: `provider`, `model`, `latencyMs`, `requests`, `cached` (a local cache hit reports 0 ms and 0 requests), and the token counts the provider returned (`inputTokens`, `outputTokens`, `cacheCreationInputTokens`, `cacheReadInputTokens`). |

### Findings

Each finding has `category`, `severity` (`critical`, `high`, `medium`, `low`), `title`, `description` and `analysisPass`. Optional fields are `evidence`, `lineNumber` (a line in the scanned content, or `null`), `file`, `confidence` (0 to 1), `fix`, `sentTo` (the sites a key or private data is sent to, with `"unknown"` for an address ClawVet could not read), `keys` (the secret environment variables that send carries), and `disqualifying` (a known-bad indicator that blocks on its own).

`category` and `title` are free text. Rules are added and renamed between releases, so do not gate on their exact values. Gate on `severity`, `prediction`, `verdict`, `recommendation` or `status`.

## Verdict

`verdict` maps the result onto the three labels ClawScan and most benchmarks use.

| `verdict` | When |
|---|---|
| `malicious` | `recommendation` is `block` and the findings themselves block: `riskScore` at or above 76, a disqualifying finding, or a malicious `--semantic` verdict. |
| `clean` | `status` is `complete` and `recommendation` is `approve`. |
| `suspicious` | Everything else. That includes every `status: "failed"` report whose findings do not block on their own. |

Incomplete inspection never has a `clean` verdict. A block that comes only from a coverage gap, such as an unbundled script, is `suspicious`: ClawVet could not see the code, which is not the same as seeing malware.

`prediction` is the same decision `clawvet gate` makes, as a label: `malicious` when the gate blocks, `suspicious` when it asks, `clean` when it allows. With `--strict` it follows `clawvet gate --strict`.

Do not work it out from `recommendation` and `status`, which can be stricter. A scan tells the author about a script the skill names and does not ship. The gate lets that skill in if nothing in it downloads anything that could be the script, because then it has nothing to run. By default such a skill has `status: "failed"`, `recommendation: "warn"`, `verdict: "suspicious"` and `prediction: "clean"`. With `--strict` the gate blocks it, so `recommendation` is `block` and `prediction` is `malicious`. Before 0.31.1 its `prediction` was `suspicious`.

The other difference from `verdict` is a block that comes only from a coverage gap, such as downloaded code passed to `eval` or a script piped into a shell. `verdict` calls that `suspicious`, `prediction` calls it `malicious`, because the gate stops the install. Use `prediction` when the label decides what happens to the skill, as in ClawScan, which reads `prediction` before `verdict`. Use `verdict` when you want to tell what the findings show apart from what ClawVet could not read.

`verdict` and `prediction` do not depend on `--fail-on`. A clean skill scanned with `--fail-on low` can exit 1 because of a low finding and still report `clean`.

## Stability

Within one `schemaVersion`, changes are additive only:

- New top-level fields, new optional fields inside findings or coverage gaps, and new values in `capabilities[].kind` or `coverage.*[].rule` can appear in any release.
- No field is removed or renamed, and no field changes type or meaning.
- The `verdict`, `prediction`, `status`, `recommendation` and severity value sets do not change.
- The exit codes above do not change.

Anything else bumps `schemaVersion`. A consumer should ignore fields it does not know, and should refuse, or at least flag, a `schemaVersion` it was not written for.

The JSON goes to stdout as one document. Progress messages, warnings and errors go to stderr.

## Example

```bash
clawvet scan ./my-skill --format json > report.json
code=$?
if [ "$code" -eq 2 ]; then echo "scan did not run" >&2; exit 2; fi
jq -r '.verdict' report.json
```
