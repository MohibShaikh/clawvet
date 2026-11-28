#!/usr/bin/env node
// Reproducible benchmark scoreboard. Locates (or downloads) the pinned corpora
// on the host, scans every third-party skill inside the no-network sandbox
// (benchmarks/capability-diff/sandbox.sh), scores with the existing harnesses,
// and writes aggregate numbers only to docs/scoreboard.json and docs/scoreboard.md.
// Per-case rows stay in the run directory under ~/.cache, never in the repo:
// SkillTrustBench is CC BY-NC-SA 4.0 and MalSkillBench is research-only.
//
//   node scripts/bench-scoreboard.mjs [--only stb,msb,capdiff] [--include-msb-test] [--allow-dirty]
//
// Environment: BENCH_CACHE (default ~/.cache/clawvet-bench), MSB (the
// MalSkillBench checkout; default ~/personal-projects/jev-skillbench/data/MalSkillBench).
//
// Splits. SkillTrustBench: the tuning set (full v1.0 minus the 556-case
// leaderboard subset and minus every case sharing a skill name with it); the
// 556 subset itself is never scanned or scored here. MalSkillBench: the tune
// half of the family split; the held-out test half is not read unless
// --include-msb-test is given. ClawHub: every cached benign version pair.
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const CACHE = process.env.BENCH_CACHE ?? join(homedir(), ".cache/clawvet-bench");
const MSB_ROOT = process.env.MSB ?? join(homedir(), "personal-projects/jev-skillbench/data/MalSkillBench");
const STB = join(CACHE, "skilltrustbench");
const CLAWHUB = join(CACHE, "clawhub");
const STB_REPO = "cuhk-zhuque/SkillTrustBench";
const STB_REV = "ef338a5"; // pinned in benchmarks/security-signals/README.md
const STB_FILES = ["skilltrustbench_556_v1_1.zip", "benchmark_full_v1.0.zip", "subsets/skilltrustbench_556_v1_1/ground_truth.jsonl", "metadata/case_metadata.jsonl"];
const SANDBOX = join(REPO, "benchmarks/capability-diff/sandbox.sh");

const argv = process.argv.slice(2);
const flag = (name) => argv.includes(name);
const onlyArg = argv.indexOf("--only");
const only = new Set(onlyArg >= 0 ? argv[onlyArg + 1].split(",") : ["stb", "msb", "capdiff"]);
const includeMsbTest = flag("--include-msb-test");

const log = (line) => process.stderr.write(`${line}\n`);
const sh = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: "utf8", cwd: REPO, ...opts });
const sha256File = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
const pct = (x, n) => (n ? Math.round(1000 * x / n) / 10 : null);

// Hash of every file under a directory: relative path and content hash, sorted.
function sha256Tree(root) {
  const hash = createHash("sha256");
  let files = 0;
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const path = join(dir, name);
      const st = statSync(path, { throwIfNoEntry: false });
      if (!st) continue;
      if (st.isDirectory()) walk(path);
      else if (st.isFile()) { hash.update(`${relative(root, path)}\0${sha256File(path)}\n`); files++; }
    }
  };
  walk(root);
  return { sha256: hash.digest("hex"), files };
}

// Runs one stage in the sandbox unless its output is already in the run
// directory, and returns the stage's measured wall-clock seconds either way.
function stage(out, env, args) {
  const timing = `${out}.seconds`;
  if (!existsSync(out)) {
    const started = Date.now();
    const res = spawnSync(SANDBOX, args, { cwd: REPO, env: { ...process.env, ...env }, stdio: ["ignore", "inherit", "inherit"] });
    if (res.status !== 0) throw new Error(`sandbox run failed (${res.status}): ${args.join(" ")}`);
    writeFileSync(timing, String(Math.round((Date.now() - started) / 1000)));
  }
  return existsSync(timing) ? Number(readFileSync(timing, "utf8")) : null;
}

// ---- Provenance --------------------------------------------------------------
const commit = sh("git", ["rev-parse", "HEAD"]).trim();
const dirty = sh("git", ["status", "--porcelain", "--", "packages", "apps/api/src", "benchmarks", "scripts"]).trim() !== "";
if (dirty && !flag("--allow-dirty")) {
  log("The tree has uncommitted changes under packages/, benchmarks/ or scripts/. Commit first so the scoreboard names the code it measured, or pass --allow-dirty.");
  process.exit(2);
}
const image = sh("docker", ["image", "inspect", "--format", "{{.Id}}", "node:22.16.0-slim"]).trim();
const runDir = join(CACHE, "runs", `scoreboard-${commit.slice(0, 12)}${dirty ? "-dirty" : ""}`);
mkdirSync(runDir, { recursive: true });
log(`run directory ${runDir}`);

const board = {
  schemaVersion: 1,
  note: "Aggregate numbers only. Every value is measured by scripts/bench-scoreboard.mjs on the commit below.",
  clawvet: { commit, dirty },
  sandbox: { image: "node:22.16.0-slim", id: image, network: "none" },
  generatedAt: new Date().toISOString(),
  runtimeSeconds: {},
  benchmarks: {},
};

// ---- SkillTrustBench tuning set ------------------------------------------------
async function ensureSkillTrustBench() {
  for (const file of STB_FILES) {
    const dest = join(STB, "dl", file);
    if (existsSync(dest)) continue;
    log(`downloading ${STB_REPO}@${STB_REV} ${file}`);
    const res = await fetch(`https://huggingface.co/datasets/${STB_REPO}/resolve/${STB_REV}/${file}`);
    if (!res.ok) throw new Error(`download ${file}: HTTP ${res.status}`);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, Buffer.from(await res.arrayBuffer()));
  }
  // Unpacking only writes files; extract-zip.py refuses paths that leave the folder and symlinks.
  const extract = join(REPO, "benchmarks/security-signals/extract-zip.py");
  if (!existsSync(join(STB, "full/benchmark_full_v1.0"))) sh("python3", ["-I", extract, join(STB, "dl/benchmark_full_v1.0.zip"), join(STB, "full")]);
  if (!existsSync(join(STB, "extract/skilltrustbench_556_v1_1"))) sh("python3", ["-I", extract, join(STB, "dl/skilltrustbench_556_v1_1.zip"), join(STB, "extract")]);
  if (!existsSync(join(STB, "tune-labels.json"))) log(sh("python3", ["-I", join(REPO, "benchmarks/security-signals/make-tuning-set.py"), STB]).trim());
}

async function runSkillTrustBench() {
  await ensureSkillTrustBench();
  const out = join(runDir, "stb-tune.jsonl");
  board.runtimeSeconds.skillTrustBenchTune = stage(out, { SKILLS: join(STB, "tune"), OUT: runDir, MEM: "8g" },
    ["npx", "tsx", "benchmarks/security-signals/run.mts", "/skills", "/out/stb-tune.jsonl"]);
  const scored = JSON.parse(sh("python3", ["-I", join(REPO, "benchmarks/security-signals/score-skilltrustbench.py"), join(STB, "tune-labels.json"), out, "--json"]));
  board.benchmarks.skillTrustBench = {
    dataset: `${STB_REPO}@${STB_REV} (CC BY-NC-SA 4.0)`,
    split: "tuning set: full v1.0 minus the 556-case leaderboard subset and minus cases sharing a skill name with it (make-tuning-set.py)",
    files: Object.fromEntries(STB_FILES.map((f) => [f, sha256File(join(STB, "dl", f))])),
    labelsSha256: sha256File(join(STB, "tune-labels.json")),
    harness: "benchmarks/security-signals/run.mts (evaluateSkill, default profile, static) + score-skilltrustbench.py",
    mapping: "allow = normal, warn = suspicious, block = malicious",
    cases: scored.cases, labels: scored.labels, errors: scored.errors,
    metrics: Object.fromEntries(Object.entries(scored.metrics["clawvet gate (static)"]).map(([k, v]) => [k, Math.round(v * 10000) / 10000])),
  };
}

// ---- MalSkillBench (gate-eval) ----------------------------------------------------
const msbSkills = join(MSB_ROOT, "Dataset/Skills");
function msbProvenance() {
  let rev = null;
  try { rev = sh("git", ["-C", MSB_ROOT, "rev-parse", "HEAD"]).trim(); } catch { /* not a checkout */ }
  return { repo: "lxyeternal/MalSkillBench (academic research only)", rev, inventorySha256: sha256File(join(msbSkills, "malware/_source_inventory.txt")) };
}

function runMalSkillBench() {
  const prov = sh("npx", ["tsx", "benchmarks/gate-eval/evaluate.mts", msbSkills, "-"], { env: { ...process.env, PROVENANCE_ONLY: "1" } }).trim();
  const halves = includeMsbTest ? ["tune", "test"] : ["tune"];
  const out = join(runDir, includeMsbTest ? "msb-all.jsonl" : "msb-tune.jsonl");
  board.runtimeSeconds.malSkillBench = stage(out, { SKILLS: msbSkills, OUT: runDir, MEM: "8g", PROVENANCE: prov, ...(includeMsbTest ? {} : { HALF: "tune" }) },
    ["npx", "tsx", "benchmarks/gate-eval/evaluate.mts", "/skills", `/out/${out.split("/").pop()}`]);
  const result = {};
  for (const half of halves) {
    const { counts } = JSON.parse(sh("node", [join(REPO, "benchmarks/gate-eval/report.mjs"), out, half, "--json"]));
    result[half] = Object.fromEntries(Object.entries(counts).map(([cohort, groups]) => [cohort,
      Object.fromEntries(Object.entries(groups).map(([g, c]) => [g, { n: c.n, blockedPct: pct(c.blocked, c.n), stoppedPct: pct(c.stopped, c.n) }]))]));
  }
  board.benchmarks.malSkillBench = {
    dataset: msbProvenance(),
    split: includeMsbTest ? "tune and held-out test halves (--include-msb-test)" : "tune half of the family split; the test half was not read",
    harness: "benchmarks/gate-eval/evaluate.mts (evaluateSkill, default profile) + report.mjs",
    cohorts: "all: every skill; complete: skills whose referenced files are all present",
    result,
  };
}

// ---- Capability diff: benign ClawHub updates and MalSkillBench rug-pulls ------------
function runCapabilityDiff() {
  const out = join(runDir, "capdiff.jsonl");
  board.runtimeSeconds.capabilityDiff = stage(out, { SKILLS: CLAWHUB, MSB: msbSkills, OUT: runDir, MEM: "8g", MSB_HALF: "tune" },
    ["npx", "tsx", "benchmarks/capability-diff/measure.mts", "/skills", "/msb", "/out/capdiff.jsonl"]);
  const rows = readFileSync(out, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const ok = rows.filter((r) => !r.error);
  const benign = ok.filter((r) => r.set === "benign");
  // Every distinct benign version, with the gate's decision on it.
  const versions = new Map();
  for (const r of benign) { versions.set(r.before, r.decisions[0]); versions.set(r.after, r.decisions[1]); }
  const decisions = [...versions.values()];
  const malicious = {};
  for (const label of ["CI", "MIXED", "PI"]) {
    const rs = ok.filter((r) => r.set === "malicious" && r.label === label && r.half === "tune");
    malicious[label] = { pairs: rs.length,
      gateStoppedPct: pct(rs.filter((r) => r.decisions[1] !== "allow").length, rs.length),
      gatePlusDiffStoppedPct: pct(rs.filter((r) => r.decisions[1] !== "allow" || r.asks.length).length, rs.length) };
  }
  const manifest = join(CLAWHUB, "manifest.json");
  board.benchmarks.clawHubUpdates = {
    dataset: { source: "clawhub.ai, most-downloaded skills (benchmarks/capability-diff/fetch-clawhub.mts)", manifestSha256: sha256File(manifest), tree: sha256Tree(CLAWHUB) },
    split: "every cached benign version pair (both halves)",
    harness: "benchmarks/capability-diff/measure.mts",
    pairs: rows.filter((r) => r.set === "benign").length, scannedPairs: benign.length, errors: rows.filter((r) => r.set === "benign" && r.error).length,
    updatesAskingPct: { quiet: pct(benign.filter((r) => r.asks.length).length, benign.length), strict: pct(benign.filter((r) => r.asksAll.length).length, benign.length) },
    versions: decisions.length,
    gateBlockedPct: pct(decisions.filter((d) => d === "block").length, decisions.length),
    gateStoppedPct: pct(decisions.filter((d) => d !== "allow").length, decisions.length),
  };
  board.benchmarks.malSkillBenchRugPulls = {
    dataset: msbProvenance(),
    split: "tune half; benign seed to generated malicious variant",
    harness: "benchmarks/capability-diff/measure.mts",
    errors: rows.filter((r) => r.set === "malicious" && r.error).length,
    result: malicious,
  };
}

// ---- Markdown ---------------------------------------------------------------------
function markdown(b) {
  const lines = [
    "# Benchmark scoreboard",
    "",
    `Generated by \`scripts/bench-scoreboard.mjs\` for ClawVet commit \`${b.clawvet.commit.slice(0, 12)}\`${b.clawvet.dirty ? " (uncommitted changes)" : ""} on ${b.generatedAt.slice(0, 10)}. Every number is measured. Third-party skills were scanned in \`${b.sandbox.image}\` with no network. Aggregates only: the datasets' licenses do not allow publishing cases or per-case results. Provenance (dataset revisions and file hashes) is in [scoreboard.json](scoreboard.json).`,
    "",
  ];
  const s = b.benchmarks.skillTrustBench;
  if (s) {
    lines.push("## SkillTrustBench, tuning set", "", `${s.cases} cases (${Object.entries(s.labels).map(([k, v]) => `${v} ${k}`).join(", ")}). ${s.split}. The 556-case leaderboard subset is not used. Gate decisions, static only: ${s.mapping}.`, "",
      "| Accuracy | Macro F1 | Malicious F1 | Malicious recall | Normal skills flagged |", "|---|---|---|---|---|",
      `| ${s.metrics.accuracy.toFixed(3)} | ${s.metrics.macroF1.toFixed(3)} | ${s.metrics.maliciousF1.toFixed(3)} | ${s.metrics.maliciousRecall.toFixed(3)} | ${(100 * s.metrics.normalFlagged).toFixed(1)}% |`, "");
  }
  const m = b.benchmarks.malSkillBench;
  if (m) {
    for (const [half, cohorts] of Object.entries(m.result)) {
      lines.push(`## MalSkillBench, ${half} half`, "", `${m.split}. Blocked / stopped (block or warn) by the gate, default profile.`, "",
        "| Group | All: n | All: blocked / stopped | Complete: n | Complete: blocked / stopped |", "|---|---|---|---|---|");
      for (const g of Object.keys(cohorts.all)) {
        const a = cohorts.all[g], c = cohorts.complete[g];
        lines.push(`| ${g} | ${a.n} | ${a.blockedPct}% / ${a.stoppedPct}% | ${c.n} | ${c.blockedPct}% / ${c.stoppedPct}% |`);
      }
      lines.push("");
    }
  }
  const c = b.benchmarks.clawHubUpdates;
  if (c) {
    lines.push("## ClawHub benign updates", "", `${c.scannedPairs} version pairs of popular ClawHub skills (${c.versions} distinct versions).`, "",
      "| Versions blocked by the gate | Versions stopped (block or warn) | Updates whose diff asks, default | Updates whose diff asks, `--strict` |", "|---|---|---|---|",
      `| ${c.gateBlockedPct}% | ${c.gateStoppedPct}% | ${c.updatesAskingPct.quiet}% | ${c.updatesAskingPct.strict}% |`, "");
  }
  const r = b.benchmarks.malSkillBenchRugPulls;
  if (r) {
    lines.push("## MalSkillBench rug-pull updates, tune half", "", "Benign seed updated to a generated malicious variant.", "",
      "| Attack | Pairs | Stopped by the gate | Stopped by the gate or the diff |", "|---|---|---|---|");
    for (const [label, x] of Object.entries(r.result)) lines.push(`| ${label} | ${x.pairs} | ${x.gateStoppedPct}% | ${x.gatePlusDiffStoppedPct}% |`);
    lines.push("");
  }
  lines.push("## Runtime", "", "Measured wall-clock seconds per sandbox stage, and for the invocation that wrote this file.", "",
    Object.entries(b.runtimeSeconds).map(([k, v]) => `- ${k}: ${v ?? "not recorded"} s`).join("\n"), "");
  return lines.join("\n");
}

const started = Date.now();
if (only.has("stb")) await runSkillTrustBench();
if ((only.has("msb") || only.has("capdiff")) && !existsSync(join(msbSkills, "malware/_source_inventory.txt"))) {
  log(`MalSkillBench not found at ${MSB_ROOT}; set MSB. Skipping msb and capdiff.`);
  only.delete("msb"); only.delete("capdiff");
}
if (only.has("msb")) runMalSkillBench();
if (only.has("capdiff")) runCapabilityDiff();
board.runtimeSeconds.thisInvocation = Math.round((Date.now() - started) / 1000);
writeFileSync(join(REPO, "docs/scoreboard.json"), `${JSON.stringify(board, null, 2)}\n`);
writeFileSync(join(REPO, "docs/scoreboard.md"), markdown(board));
log(`wrote docs/scoreboard.json and docs/scoreboard.md (${board.runtimeSeconds.thisInvocation} s)`);
