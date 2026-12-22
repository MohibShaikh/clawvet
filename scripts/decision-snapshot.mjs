#!/usr/bin/env node
// Records every decision on the tuning corpora, and diffs two recordings case
// by case. scorecard.mjs compares totals, so two cases that swap cancel out;
// here each one shows. Use it to prove a refactor changes nothing.
//
//   node scripts/decision-snapshot.mjs record [--every N] [--jobs N]
//   node scripts/decision-snapshot.mjs diff <before> <after>    (commit, commit-every40, or path)
//
// Recordings stay in ~/.cache/clawvet-bench/runs, never in the repo: the
// datasets' licenses do not allow publishing per-case results. Only tuning data
// is read. The case list comes from the last bench-scoreboard.mjs run, which
// already leaves out the held-out halves.
import { execFileSync, spawn } from "node:child_process";
import { createReadStream, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const CACHE = process.env.BENCH_CACHE ?? join(homedir(), ".cache/clawvet-bench");
const MSB = join(process.env.MSB ?? join(homedir(), "personal-projects/jev-skillbench/data/MalSkillBench"), "Dataset/Skills");
const RUNS = join(CACHE, "runs");
const [command, ...rest] = process.argv.slice(2);
const option = (name, fallback) => (rest.includes(name) ? Number(rest[rest.indexOf(name) + 1]) : fallback);
const jsonl = (path) => readFileSync(path, "utf8").trim().split("\n").map((l) => JSON.parse(l));
const die = (message) => { console.error(message); process.exit(2); };

function cases() {
  const run = readdirSync(RUNS).filter((d) => d.startsWith("scoreboard-") && ["msb-tune.jsonl", "capdiff.jsonl"].every((f) => existsSync(join(RUNS, d, f))))
    .sort((a, b) => statSync(join(RUNS, b)).mtimeMs - statSync(join(RUNS, a)).mtimeMs)[0];
  if (!run) die("Run scripts/bench-scoreboard.mjs once first; it fetches the corpora and lists the tuning cases.");
  const list = readdirSync(join(CACHE, "skilltrustbench/tune")).sort().map((id) => ({ id: `stb/${id}`, dir: `/stb/${id}` }));
  for (const r of jsonl(join(RUNS, run, "msb-tune.jsonl"))) {
    if (r.provenance) continue;
    if (r.half !== "tune") die("The MalSkillBench case list holds a held-out case; refusing to read it.");
    list.push({ id: `msb/${r.tier}/${r.name}`, dir: `/msb/${r.tier}/${r.name}` });
  }
  const hub = new Set(jsonl(join(RUNS, run, "capdiff.jsonl")).filter((r) => r.set === "benign").flatMap((r) => [r.before, r.after]));
  for (const dir of [...hub].sort()) list.push({ id: `clawhub/${dir.replace(/^\/skills\//, "")}`, dir });
  return list;
}

async function record() {
  const git = (...args) => execFileSync("git", args, { cwd: REPO, encoding: "utf8" }).trim();
  const dirty = git("status", "--porcelain", "--", "packages", "benchmarks/decision-snapshot", "scripts/decision-snapshot.mjs") !== "";
  const every = option("--every", 1), jobs = option("--jobs", 4);
  const dir = join(RUNS, `decisions-${git("rev-parse", "HEAD").slice(0, 12)}${dirty ? "-dirty" : ""}${every > 1 ? `-every${every}` : ""}`);
  mkdirSync(dir, { recursive: true });
  const list = cases().filter((_, i) => i % every === 0);
  writeFileSync(join(dir, "cases.jsonl"), list.map((c) => JSON.stringify(c)).join("\n") + "\n");
  const started = Date.now();
  // The flags of benchmarks/capability-diff/sandbox.sh, with all three corpora mounted.
  const part = (i) => new Promise((done, fail) => spawn("docker", ["run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:exec",
    "--user", `${process.getuid()}:${process.getgid()}`, "-e", "HOME=/tmp", "-e", "CLAWVET_TELEMETRY=off", "--memory", "3g", "--cpus", "1.5", "--pids-limit", "256",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-v", `${REPO}:${REPO}:ro`, "-w", REPO,
    "-v", `${join(CACHE, "skilltrustbench/tune")}:/stb:ro`, "-v", `${MSB}:/msb:ro`, "-v", `${join(CACHE, "clawhub")}:/skills:ro`, "-v", `${dir}:/out`,
    "node:22.16.0-slim", "npx", "tsx", "benchmarks/decision-snapshot/run.mts", "/out/cases.jsonl", `/out/part-${i}.jsonl`, `${i}/${jobs}`],
  { stdio: ["ignore", "inherit", "inherit"] }).on("exit", (code) => (code === 0 ? done() : fail(new Error(`shard ${i} exited ${code}`)))));
  await Promise.all(Array.from({ length: jobs }, (_, i) => part(i)));
  const parts = Array.from({ length: jobs }, (_, i) => join(dir, `part-${i}.jsonl`));
  const rows = parts.flatMap((p) => readFileSync(p, "utf8").trim().split("\n").filter(Boolean));
  if (rows.length !== list.length) die(`recorded ${rows.length} of ${list.length} cases`);
  writeFileSync(join(dir, "decisions.jsonl"), rows.join("\n") + "\n");
  for (const p of parts) rmSync(p);
  console.log(`${rows.length} cases in ${Math.round((Date.now() - started) / 1000)} s -> ${dir}`);
}

async function load(ref) {
  // <commit>, or <commit> with the suffix record gave it: abc123-every40, abc123-dirty.
  const [, sha, suffix] = ref.match(/^([0-9a-f]{12,40})(-.+)?$/) ?? [];
  const path = existsSync(ref) || !sha ? ref : join(RUNS, `decisions-${sha.slice(0, 12)}${suffix ?? ""}`);
  const file = path.endsWith(".jsonl") ? path : join(path, "decisions.jsonl");
  if (!existsSync(file)) die(`no recording at ${file}`);
  const rows = new Map();
  for await (const line of createInterface({ input: createReadStream(file) })) if (line) { const r = JSON.parse(line); rows.set(r.id, r.surfaces); }
  return rows;
}

async function diff(a, b) {
  if (!a || !b) die("usage: decision-snapshot.mjs diff <before> <after>");
  const [before, after] = [await load(a), await load(b)];
  let decisions = 0, reasons = 0;
  const only = [...before.keys()].filter((id) => !after.has(id)).length + [...after.keys()].filter((id) => !before.has(id)).length;
  for (const [id, was] of before) {
    const now = after.get(id);
    if (!now) continue;
    for (const name of new Set([...Object.keys(was), ...Object.keys(now)])) {
      const [x, y] = [was[name], now[name]];
      if (x?.d !== y?.d) { if (decisions++ < 50) console.log(`${id} [${name}]: ${x?.d ?? "none"} -> ${y?.d ?? "none"}\n    ${(y?.why ?? "").slice(0, 160)}`); }
      else if (x?.why !== y?.why && reasons++ < 10) console.log(`${id} [${name}]: same decision, new reason\n    - ${x.why.slice(0, 160)}\n    + ${y.why.slice(0, 160)}`);
    }
  }
  console.log(`${before.size} cases: ${decisions} decisions changed, ${reasons} reasons changed, ${only} cases in one recording only`);
  process.exitCode = decisions || reasons || only ? 1 : 0;
}

if (command === "record") await record();
else if (command === "diff") await diff(rest[0], rest[1]);
else die("usage: decision-snapshot.mjs record [--every N] [--jobs N] | diff <before> <after>");
