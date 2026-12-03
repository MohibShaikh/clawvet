# ClawVet in ClawScan

[`clawscan.yml`](clawscan.yml) runs ClawVet as a [ClawScan](https://github.com/openclaw/clawscan) user-defined scanner. It uses the custom-command profile format from ClawScan's `docs/scanners.md`, "Profile scanner configuration", and was checked against ClawScan v0.4.0.

The profile reads ClawVet's documented JSON output. The fields, exit codes and stability promise are in [`docs/json-schema.md`](../../docs/json-schema.md).

## Run it

1. Install the pinned ClawVet into the directory the profile mounts. Use the exact version, without install scripts, and check the registry signatures:

   ```bash
   sudo mkdir -p /opt/clawvet-0.20.0 && sudo chown "$USER" /opt/clawvet-0.20.0
   npm install --prefix /opt/clawvet-0.20.0 --ignore-scripts --no-save clawvet@0.20.0
   npm audit signatures --prefix /opt/clawvet-0.20.0
   ```

2. Run ClawScan with the profile:

   ```bash
   clawscan ./my-skill --config integrations/clawscan/clawscan.yml --profile clawvet
   ```

   ClawScan runs the command in its Docker sandbox and mounts `/opt/clawvet-0.20.0` read-only. The runtime image ships Node 24, and ClawVet needs Node 22 or later.

3. Read `gate` and `gateRules` in the artifact, `./clawscan-results/artifact.json` by default.

To pin another version, install it into a directory named for it and change the path in both places in `clawscan.yml`. Do not point the profile at `npx clawvet` or an unpinned global install: the scanner would change under you between runs, and `npx` would need the network inside the sandbox.

## What the profile runs

```text
node /opt/clawvet-0.20.0/node_modules/clawvet/dist/index.js scan --format json -- <target>
```

- No `--semantic`, `--osv` or `--remote`. Those are the only ClawVet options that use the network, so this command never makes a request. ClawScan's Docker sandbox itself starts containers with `--network bridge`, so the sandbox does not enforce this; ClawVet's command line does.
- No `--fail-on`. The result is in `prediction`, and an exit of 1 then always comes with a JSON report.
- No API keys, so no `env` or `secretEnv`.
- Targets `skill` and `plugin`. A plugin directory that ClawVet cannot scan exits 2 and ClawScan records the scanner as failed.

## How results map

| ClawVet | ClawScan | Why |
|---|---|---|
| `prediction: "malicious"` | gate rule `clawvet-malicious`, `block` | `clawvet gate` would block the install: score 76 or more, a known-bad indicator, or a coverage gap that blocks, such as downloaded code piped into a shell. |
| `prediction: "suspicious"` | gate rule `clawvet-suspicious`, `warn` | `clawvet gate` would stop and ask: findings worth review, or inspection that was incomplete. |
| `status: "failed"` | gate rule `clawvet-incomplete-inspection`, `warn` | Part of the skill went uninspected. It fires next to one of the two rules above, so the artifact says why. |
| `prediction: "clean"` | no rule fires, `gate: "pass"` | Inspection complete and approved. |
| exit 2, empty stdout | scanner `failed`, run `complete: false`, `gate: "error"` | ClawVet did not scan. ClawScan treats empty stdout as a failed scanner, and failed scanners never fire gate rules or count as clean. |

For benchmarks, ClawScan takes a scanner's prediction from the top-level JSON keys `prediction`, `verdict` and `status`, in that order, and accepts `clean`, `suspicious` and `malicious` (`internal/runner/benchmark.go`, `predictionFromObject`, at v0.4.0). ClawVet's `prediction` holds exactly those labels and is the same decision the gate rules above act on, so the benchmark scores what the profile does. `verdict` uses the same labels but calls a block that comes only from a coverage gap `suspicious`. It is there for tools that want to separate what the findings show from what ClawVet could not read (`docs/json-schema.md`).

## Checked locally

Measured on 2026-12-03 with ClawScan v0.4.0 built from source, its default Docker sandbox, and the published runtime image `ghcr.io/openclaw/clawscan-runtime@sha256:c7723e88a47f4ff61530a7f3140b0c72f51293ab8514435c7c3aeb518a8000b1` (Node 24.22.3). ClawVet was 0.20.0, packed with `npm pack` from the release commit and installed with `--ignore-scripts`. The profile was this file with one change: the install directory, because the test machine has no `/opt/clawvet-0.20.0`. The skill targets are fixtures committed to this repo. The plugin target is a folder holding only an `openclaw.plugin.json` and an `index.js` with an empty `register()`.

| Target | ClawVet exit | Scanner | Gate | Rules fired | ClawScan prediction |
|---|---|---|---|---|---|
| `apps/api/test/fixtures/benign-weather` | 0 | completed | pass | none | clean |
| `apps/api/test/fixtures/sneaky-injection` | 0 | completed | warn | suspicious | suspicious |
| `packages/cli/test/fixtures/split-payload` | 0 | completed | block | malicious | malicious |
| `benchmarks/hard-negatives/curl-installer` | 1 | completed | block | malicious, incomplete-inspection | malicious |
| `apps/api/test/fixtures/malicious-stealer` | 1 | completed | block | malicious, incomplete-inspection | malicious |
| a folder with no `SKILL.md` | 2 | failed | error | none | none, case abstains |
| the plugin folder above (target kind `plugin`) | 0 | completed | pass | none | clean |

The prediction column comes from ClawScan's own `benchmarkCasePrediction`, run on those artifacts.

`curl-installer` is the one row that changed from 0.19.0, which gated on `verdict`. It pipes a downloaded script into a shell, so `clawvet gate` blocks it. As a `verdict` that is `suspicious`, because ClawVet never saw the downloaded code. As a `prediction` it is `malicious`, because the gate stops the install. The other six rows are the same as with 0.19.0.
