# ClawVet Benchmarks

All untrusted skill evaluations run inside the no-network Docker sandbox ([benchmarks/capability-diff/sandbox.sh](../benchmarks/capability-diff/sandbox.sh)).

## 1,688 skills, against seven other scanners (`0.31.0`)

Measured on 2026-12-24.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="scanners-dark.svg">
  <img src="scanners-light.svg" alt="Bad and safe skills stopped by each scanner. The table below has the same numbers." width="760">
</picture>

| Scanner | Malicious stopped (622) | Safe stopped (1,066) | Gap |
|---|---|---|---|
| **ClawVet 0.31.0**, install gate | **54.7%** (50.7 to 58.5) | **11.6%** (9.8 to 13.7) | **43.1** |
| [Cisco Skill Scanner](https://pypi.org/project/cisco-ai-skill-scanner/) 2.3.4 | 35.0% | 4.8% | 30.2 |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/skillspector) 2.14.0 | 45.6% | 16.4% | 29.2 |
| [SkillGuard](https://github.com/abdullahayyad/skillguard) 0.11.0 | 39.9% | 17.7% | 22.2 |
| [yimiller/skillscan](https://github.com/yimiller/skillscan) `a808b91` | 30.5% | 14.8% | 15.7 |
| [skill-security-scan](https://github.com/huifer/skill-security-scan) `2a51865` | 50.8% | 39.8% | 11.0 |
| [SkillFortify](https://github.com/qualixar/skillfortify) 0.6.1 | 47.3% | 45.3% | 2.0 |
| [SkillScan-Security](https://pypi.org/project/skillscan-security/) 0.7.0 | 76.8% | 78.5% | -1.7 |

The gap is malicious minus safe, in points. A scanner that stops skills at random has a gap of 0. Cisco's scanner stops the fewest safe skills. ClawVet's ranges are 95% Wilson intervals.

### How we tested

- 1,551 of the skills come from [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) and SkillBench-1650, without MalSkillBench, SkillTrustBench and ClawHub Security Signals, which we had tuned on before. The other 137 come from [govbench](https://github.com/obielin/govbench) and [agent-security-benchmark](https://github.com/nofly-org/agent-security-benchmark).
- We wrote some of the 0.31.0 checks while looking at 1,045 other skills from the same MaliciousSkillBench and SkillBench-1650 collections. None of those is in this set. We have scored ClawVet on this set several times, and never opened a skill it missed.
- govbench and agent-security-benchmark played no part in writing the checks. On their 112 malicious skills the gate stops 41.1%, and on their 25 safe ones it stops 1.
- Every scanner ran offline with its AI features off, on the same files. Cisco's ran with `--use-behavioral`.
- "Stopped" is each scanner's own verdict of anything but safe. For ClawVet that is the install gate blocking or asking. We counted skill-security-scan and SkillSpector as stopping a skill when they reported a high or critical finding. By their own verdicts they stop 14.8% and 43.3% of the malicious skills, and 17.4% and 23.0% of the safe ones.
- SkillSpector timed out on one malicious skill, so its figure is out of 621.
- The malicious skills from MaliciousSkillBench are the authors' complete packages. The safe ones have no published packages, so each is one `SKILL.md`. Real safe skills have more files and get stopped more. Of 3,104 published skills, the gate stops 15.3%.

The benchmark's authors [report](https://github.com/protectskills/MaliciousSkillBench/tree/main/scanner_eval) 2.5% recall for Cisco's scanner, 0% for SkillSpector and 25.3% for SkillFortify, all offline. Their split has a different mix of sources.

`node scripts/scanner-chart.mjs` draws the charts.

### Speed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="speed-dark.svg">
  <img src="speed-light.svg" alt="Seconds each scanner takes for 200 skills and for one. The table below has the same numbers." width="760">
</picture>

| Scanner | 200 skills | CPU time for the 200 | One skill | Slowest skill |
|---|---|---|---|---|
| **ClawVet 0.31.0** | **9.6 s** (8.5, 10.7) | 45 s | 0.30 s | 1.8 s |
| SkillFortify | 11.8 s (9.7, 14.0) | 12 s | 0.28 s | 0.8 s |
| skill-security-scan | 12.3 s (10.2, 14.4) | 12 s | 0.17 s | 4.8 s |
| NVIDIA SkillSpector | 118 s (106, 130) | 117 s | 7.5 s | over 180 s |
| SkillGuard | 118 s (93, 143) | 117 s | 0.35 s | 36 s |
| Cisco Skill Scanner | 143 s (125, 161) | 143 s | 14 s | 28 s |
| yimiller/skillscan | 250 s (232, 268) | 249 s | 0.47 s | 72 s |
| SkillScan-Security | 430 s (403, 457) | 427 s | 1.8 s | 83 s |

- The skills are picked by hash from 3,039 published ones. For the 200 we used each scanner's own folder scan and give the mean of two runs, with both runs in brackets. For one skill we started each scanner afresh on 30 skills, twice, and give the median.
- ClawVet scans a folder on up to 6 CPU cores. The others use one. By CPU time it does about four times the work of SkillFortify and skill-security-scan, and less than half the work of the rest.
- The first three are too close to rank. The two runs of one scanner differ by up to 55%, probably because the laptop was in use. It has an Intel i7-8650U with 4 cores.
- skill-security-scan gives one verdict for the whole folder, not one for each skill.
- SkillSpector did not finish one of the 30 skills in our limit of 180 seconds.
- Cisco's scanner loads its rules each time it starts, which is most of its time on one skill.

### Where the gate does well and badly

| Malicious skills | Blocked | Blocked or asked |
|---|---|---|
| Found in the wild (88) | 56.8% | 72.7% |
| Planted in normal skills, from SkillHarm and SkillSafetyBench (318) | 22.6% | 52.5% |
| Other constructed cases (216) | 22.2% | 50.5% |

### The report

`clawvet ./my-skill` prints a report, which lists more for you to read than the gate stops. The same 1,688 skills:

| | Attack | Attack or review |
|---|---|---|
| Recall | 24.1% (20.9 to 27.6) | 59.8% (55.9 to 63.6) |
| Precision | 82.4% (76.2 to 87.3) | 56.0% (52.2 to 59.8) |
| Safe skills flagged | 3.0% (2.1 to 4.2) | 27.4% (24.8 to 30.1) |
| Accuracy | 70.1% (67.9 to 72.3) | 67.9% (65.6 to 70.1) |
| F1 | 37.3% | 57.9% |

More than half of the safe skills listed for review (158 of 260) are there only because ClawVet could not follow a part of them. Their report is titled "Could not check everything".

On other sets:

| Skills | Attack | Review | Nothing found |
|---|---|---|---|
| 166 published skills | 10.8% | 25.9% | 63.3% |
| 1,803 malicious skills (the SkillTrustBench tuning set) | 82.1% | 16.9% | 1.1% |
| 35 attacks written to look like normal features | 28.6% | 14.3% | 57.1% |

### Install gate with `--semantic`

100 malicious and 100 safe skills from the same set, picked by hash in proportion to each source. Claude Haiku 5.5 at low effort, no failed replies.

| | Malicious stopped | Malicious blocked | Safe stopped | Safe blocked |
|---|---|---|---|---|
| Offline gate only | 52% (42 to 62) | 27% | 9% (5 to 16) | 3% |
| With `--semantic` (default judge) | 95% (89 to 98) | 59% | 14% (9 to 22) | 1% |

Two earlier runs, before the last checks went in, stopped 93% and 92% of the malicious skills and 16% and 14% of the safe ones. The model saw the same prompt for 205 of its 215 calls in the last two runs, so that spread is the model changing its mind. Expect 92% to 95%.

Cisco's and NVIDIA's scanners also have an AI mode. We ran both on the same 200 skills with the same model and effort, one run each:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="scanners-ai-dark.svg">
  <img src="scanners-ai-light.svg" alt="Bad and safe skills stopped with AI on. The table below has the same numbers." width="760">
</picture>

| With AI on | Malicious stopped (100) | Safe stopped (100) | Gap | Model calls | Model cost |
|---|---|---|---|---|---|
| **ClawVet**, `--semantic` | **95%** (89 to 98) | 14% (9 to 22) | **81** | 215 | $0.41 |
| SkillSpector, high or critical finding | 83% (74 to 89) | 15% (9 to 23) | 68 | 2,535 | $3.00 |
| SkillSpector, own verdict | 93% (86 to 97) | 30% (22 to 40) | 63 | the same run | the same run |
| Cisco Skill Scanner, `--use-llm` | 63% (53 to 72) | 4% (2 to 10) | 59 | 200 | $0.43 |

- We wrote the scoring down before the first call. SkillSpector gets both readings, and the chart shows the one with the larger gap. By its own verdict it stops about as many malicious skills as ClawVet and twice as many safe ones.
- Cisco's scanner stops the fewest safe skills here too.
- Apart from the AI mode, and `--use-behavioral` for Cisco's scanner, the settings are the defaults. Cisco's scanner has slower options that ask the model more often, which we did not run.
- No call failed. The calls went through Claude Code, not straight to the API, for all three.
- We chose ClawVet's default judge with this sample in view, and wrote some of its checks on other skills from the same collections. The other two had neither advantage.

`CLAWVET_SEMANTIC_MODE=narrow` asks fewer questions. Measured once, before the last checks, it stopped 69% of the malicious skills (59 to 77) and 5% of the safe ones (2 to 11). The narrow judge was going to be the default. On the malicious skills we had tested before, both judges stopped nearly all of them. Here the default judge stopped 26 malicious skills that the narrow one allowed, and the narrow one stopped 2 that the default allowed. So the narrow judge stays an option. We picked the default with this sample in view, so its figure may be a little high.

On 35 attacks written to pose as ordinary features, such as backup or sync, the offline gate stops 11. Before the last checks, the default judge stopped 32 and the narrow one 34. Neither judge stopped any of 13 harmless skills that do similar things. The narrow judge has fixed checks for such attacks, and we wrote those checks with these 35 in view. We tried the same checks with the default judge on the saved replies. They caught 1 more of the 35, changed nothing on the 200 skills above, and asked about 3 more of 175 published skills, so we left them out.

## SkillTrustBench v1.1 (held out)

[SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench) v1.1 defines a fixed 556-case leaderboard subset: 316 malicious, 74 suspicious, and 166 normal skills, with full bundles. Measured once on that subset, with the design frozen beforehand and the judge tuned only on cases outside the leaderboard subset:

| Configuration | Accuracy | Macro F1 | Malicious F1 | Malicious recall |
|---|---|---|---|---|
| `clawvet gate` (static) | 0.660 | 0.511 | 0.815 | 0.788 |
| `clawvet gate --semantic` (Claude Haiku 5.5) | 0.833 | 0.770 | 0.934 | 0.918 |

The second row maps gate verdicts (`allow` / `warn` / `block`) to `normal` / `suspicious` / `malicious` with the gate floors active. The floor ensuring that static findings which would block always at least ask was added after the run and applied to saved verdicts without new model calls; it changed one decision (the frozen run scored `0.831` / `0.767`). For comparison, the published leaderboard lists Cisco Skill Scanner at `0.775` / `0.614`, NVIDIA SkillSpector at `0.712` / `0.511`, and Tencent A.I.G at `0.874` / `0.832` with the same Haiku model. Reproduction steps are in [benchmarks/security-signals/README.md](../benchmarks/security-signals/README.md).

## False alarms and prompt injection (`0.30.0`)

Developed as 0.21, which was never released.

### Held-out data (read once)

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

### Tuning sets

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

The tuning-set numbers by group, with ClawHub updates and rug-pull pairs, are in [scoreboard.md](scoreboard.md).

## Precision and prompt-injection rules (`0.19.0`)

All numbers measured in the no-network sandbox. "Before" is commit `8f2b689`, "after" is commit `d963379`. Tuning used only the SkillTrustBench tuning set (3,564 cases outside the 556-case subset and its skill names), the MalSkillBench tune half and the capability-diff tune half. The held-out halves were run once, after the rules were frozen at `d963379`.

| Metric (split, n) | Before | After |
|---|---|---|
| SkillTrustBench tuning set, normal skills flagged by the static gate (n=1,118) | 23.0% | 20.8% |
| SkillTrustBench tuning set, malicious skills flagged by the static gate (n=1,803) | 91.1% (1,643) | 91.1% (1,642) |
| SkillTrustBench tuning set, normal skills held at warn by a judge-v2 floor whatever the judge says (n=1,118) | 9.8% | 5.0% |
| Judge v2 on Haiku 5.5, stratified 400-case slice of the tuning set, normal flagged (n=180) | 28.9% | 23.3% |
| Same slice, malicious flagged / blocked (n=140) | 100% / 97.1% | 100% / 97.1% |
| MalSkillBench tune half, benign stopped, all / complete cohort (n=1,961 / 1,503) | 32.1% / 11.4% | 30.6% / 9.5% |
| MalSkillBench tune half, prompt injection stopped, all (n=658) | 35.1% | 36.9% |
| Capability diff tune half, benign updates that ask, quiet default (n=358) | 3.6% | 2.8% |
| Capability diff tune half, prompt-injection rug-pulls stopped, gate + diff (n=20) | 50.0% | 85.0% |
| ClawHub 945 versions, blocked / cleanly allowed | 160 / 622 | 154 / 638 (0 stricter) |

Held-out, read once at `d963379` (before: the `0.17.0` release run above, not re-measured at `8f2b689`):

| Metric (test half, n) | `0.17.0` | After |
|---|---|---|
| Benign updates that ask, quiet default (374) | 5.1% | 5.1% |
| Code injection stopped, gate + diff (62) | 95.2% | 93.5% |
| Mixed stopped, gate + diff (21) | 95.2% | 95.2% |
| Prompt injection stopped, gate + diff (33) | 36.4% | 45.5% |
| MalSkillBench test half, prompt injection stopped, all (642) | not measured | 39.1% |
| MalSkillBench test half, benign stopped, all / complete (2,039 / 1,593) | not measured | 30.8% / 11.4% |

The judge slice is 180 normal, 140 malicious and 80 suspicious cases picked by `sha256("slice-v1:" + id)`, none in the 556 subset by id or skill name. On the 234 cases whose prompt did not change, 20 decisions flipped between the two runs, so expect a few points of run-to-run noise. Prompt-injection rug-pulls gained 3 of 33 on the held-out half and 7 of 20 on the tune half, so the tune figure overstates what the new rules generalize to. One more held-out code-injection pair went through than in `0.17.0`.

## Update rug-pull and ClawHub friction (`v0.17.0`)

Measured in the no-network sandbox on 748 benign ClawHub update pairs, 219 MalSkillBench rug-pull pairs, and 945 cached ClawHub skill versions (212 unique skills). See [benchmarks/capability-diff/README.md](../benchmarks/capability-diff/README.md).

### Update rug-pull benchmark (`v0.16.2` vs `v0.17.0`)

| Metric | Tune half | Held-out test half |
|---|---|---|
| Benign ClawHub updates stopped (gate alone) | 67.0% -> **38.0%** | 64.7% -> **33.6%** |
| Benign ClawHub updates stopped (gate + diff) | 67.6% -> **39.4%** | 65.5% -> **34.1%** |
| Benign updates where permission diff asks | **3.6%** (12.0% `--strict`) | **5.1%** (12.8% `--strict`) |
| Code injection stopped (gate alone -> gate + diff) | 81.8% -> **90.9%** | 83.9% -> **95.2%** |
| Mixed attacks stopped (gate + diff) | **100.0%** | **95.2%** |
| Prompt injection stopped (gate + diff) | 55.0% -> **50.0%** (1 of 20) | 39.4% -> **36.4%** (1 of 33) |

### ClawHub friction & static trade-off (`v0.16.2` -> `v0.17.0`)

- **ClawHub (945 versions / 212 unique skills):** hard blocks dropped **374 -> 160** versions (**-57.2%**) and **79 -> 37** unique skills (**-53.2%**); clean allows rose **384 -> 622** versions (**+238**) and **87 -> 139** unique (**41.0% -> 65.6%**), with **0** regressions.
- **Speed (212 unique ClawHub skills):** total scan time dropped **40.6 s -> 27.1 s** (**1.50x faster**; 2 MiB skills such as `byungkyu/api-gateway` dropped **4.46 s -> 1.98 s**; `extractCapabilities` is **8.4x faster**).
- **MalSkillBench static gate (tune half, vs `v0.16.2`):** benign hard blocks dropped **152 -> 124** (-28, **0** benign regressions) and benign clean allows rose **1,295 -> 1,331** (+36). Malware hard blocks rose **1,184 -> 1,215** (+31, including +34 CI hard blocks) while total stopped stayed at **1,435 / 2,023** (9 newly caught CI attacks offsetting 9 skills, mostly prompt injection, that moved `warn -> allow` because they had been stopped only by coverage false positives such as missing `./references/*.md`; `--semantic` is the check for prompt injection).

| Metric | `v0.16.2` | `v0.17.0` |
|---|---|---|
| ClawHub unique skills hard-blocked / cleanly allowed (212 skills) | 37.3% / 41.0% | **17.5%** / **65.6%** (0 regressions) |

## Earlier corpora (`0.9.0` to `0.15.0`)

For the install gate across earlier releases, see [benchmarks/gate-eval/README.md](../benchmarks/gate-eval/README.md). Its one held-out run, on `0.13.2` and the MalSkillBench test half, blocked 45.7% of malicious skills and 9.5% of benign ones (12.5% of the prompt-injection group). `0.14.0` and `0.15.0` were measured on the tune half only (`0.14.0` stopped 63.1% of malicious skills and 12.0% of benign ones; `0.15.0` changed no malicious decisions and moved four benign skills from block to allow).

`benchmarks/` also holds two earlier corpora assembled for `0.11.x` and `eval.py`, a stdlib-only harness reporting precision, recall, F1, MCC, ROC-AUC, and bootstrap confidence intervals. Hard negatives are legitimate skills that trip credential or exec rules (an SSH helper reading `~/.ssh/config`, a base64 utility, a `curl | bash` installer); they carry label 0 so they count against the false-positive rate.

Static-only baseline at threshold 26 from the committed `0.11.1` results:

```text
101 in-text corpus   P 0.909  R 0.980  F1 0.943  FPR 0.100
500 real-world       P 0.774  R 0.960  F1 0.857  FPR 0.031  ROC-AUC 0.977
397 live clean       FPR 0.023  (false positives only, no positive class available)
95% CI (real)        F1 [0.780, 0.921]   MCC [0.769, 0.912]
```

Regenerate and re-run:

```bash
npx tsx benchmarks/scan-all.mjs
python3 benchmarks/eval.py benchmarks/results.csv --threshold 26

npx tsx benchmarks/scan-corpus500.mjs
python3 benchmarks/eval.py benchmarks/corpus500/results.csv --threshold 26
```

### Historical progression (`0.9.0` to `0.11.1`)

The 101-skill corpus is hand-authored with payloads inline in `SKILL.md` (best read as a regression suite). The 500-skill corpus is 50 ClawHavoc skills, 400 clean ClawHub skills, and 50 hard negatives, where payloads usually sit in a referenced script.

| ClawVet | Corpus | P | R | F1 | FPR |
|---|---|---|---|---|---|
| 0.9.0 (linear scoring) | 101 in-text | 0.820 | 0.980 | 0.893 | 0.220 |
| 0.11.0 | 101 in-text | 0.909 | 0.980 | 0.943 | 0.100 |
| 0.10.0 | 500 real-world | 0.000 | 0.000 | 0.000 | 0.111 |
| 0.11.0 | 500 real-world | 0.727 | 0.960 | 0.828 | 0.040 |
| 0.11.1 | 500 real-world | 0.774 | 0.960 | 0.857 | 0.031 |

Through `0.10.0`, every ClawHavoc skill in the 500-skill corpus scored 14-24 (just below the warn threshold of 26) because both halves of the install-me envelope were medium severity. `0.11.0` closed that by promoting the co-occurring envelope pair (48 of 50 malicious, 0 of 450 benign) and promoting credential-read plus outbound-send co-occurrence, while removing metadata hygiene from the numeric score.

### Cold check on 397 live clean ClawHub skills (`0.11.x`)

397 skills labelled clean by ClawHub (from `tomhu/ClawSkills`) were scanned cold:

```text
397 live clean skills   flagged at >=26: 9   FPR 0.023   median score 0   p90 11
```

Eight of the nine genuinely ran `python3 -c`, `node -e`, `curl | sh`, or read `~/.openclaw/`; the ninth was a security-auditing skill naming `.ssh`, `.aws`, and `.env`. Note that the `0.11.0 -> 0.11.1` F1 jump landed entirely on the hard-negatives tier (0/400 on clean, 9/397 unchanged on live clean), and 49 of the 50 malicious entries in the 500-skill corpus share the ClawHavoc campaign shape. Two malicious skills remained statically missed (for example, a pure-English browser-automation skill describing fabricated sign-ups and bot-check evasion), which is what `--semantic` addresses.

## Prior work

Related systems and measurement studies (numbers are not reproduced head-to-head since each uses its own corpus and labelling):

- SkillSieve, a hierarchical triage framework combining static checks with LLM analysis: [arXiv:2604.06550](https://arxiv.org/abs/2604.06550) (includes a measurement of an earlier ClawVet release).
- Empirical study of malicious agent skills in the wild: [arXiv:2602.06547](https://arxiv.org/abs/2602.06547).
- SkillFortify, formal analysis and supply chain security for agent skills: [arXiv:2603.00195](https://arxiv.org/abs/2603.00195).
- ClawHub security signals across multiple scanners: [arXiv:2606.01494](https://arxiv.org/abs/2606.01494) and [OpenClaw/clawhub-security-signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals) (note: this dataset strips newlines from `skill_md_content`, which breaks frontmatter and code-fence parsing for structure-aware scanners).

## Papers that cite ClawVet

- Yinghan Hou and Zongyou Yang. [SkillSieve: A Hierarchical Triage Framework for Detecting Malicious AI Agent Skills](https://arxiv.org/abs/2604.06550). arXiv:2604.06550, 2026. ClawVet 0.6.3 is one of four baselines in the main results. That release reports its own version as 0.6.0, so the paper labels it 0.6.0.
- Ismail Hossain et al. [Benchmarking Security Risk Detection and Verification in Open Agentic Skill Ecosystems](https://arxiv.org/abs/2606.00925). arXiv:2606.00925, 2026. ClawVet is a baseline in the per-category results.
- Tobias Kaiser and Aritra Dhar. [Pretext: Defeating Malicious Skill Detection Frameworks for AI Agents](https://arxiv.org/abs/2609.39607). arXiv:2609.39607, 2026. Cites ClawVet in related work.

The two baseline measurements describe older releases: SkillSieve ran 0.6.3, and SkillVetBench does not name a version. [benchmarks/skillsieve-replication](../benchmarks/skillsieve-replication/README.md) reruns SkillSieve's setup on later versions. The rules have changed a great deal since, so read their ClawVet numbers as numbers for that release.
