#!/usr/bin/env node
// Paired quality and latency benchmark on the committed 101-skill corpus
// (malicious/, benign/, hard-negatives/). One process measures both, so a
// change that buys recall with a ReDoS, or speed with lost detections, shows
// up in the same run.
//
//   npx turbo build --filter=@clawvet/shared     # this script runs the built dist
//   node benchmarks/ci-bench.mjs                  # human-readable report
//   node benchmarks/ci-bench.mjs --json           # machine-readable report
//   node benchmarks/ci-bench.mjs --check          # exit 1 if a gate below fails
//   node benchmarks/ci-bench.mjs --iterations 10  # warm passes over the corpus (default 5)
//
// Quality uses the scanner's warn line (score >= 26 is flagged). Latency gates
// are ceilings sized for a shared GitHub Actions runner: they exist to catch a
// ReDoS or an accidental quadratic pass, not to track a few percent.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = resolve(HERE, "../packages/shared/dist/index.js");
const THRESHOLD = 26;

// Floors one fixture below the measured baseline, so a single regression on
// either side of the corpus fails. Baseline on 5c570e0: TP=50 FP=5 TN=45 FN=1.
const QUALITY_GATES = { precision: 0.89, recall: 0.96, f1: 0.92, maxFpr: 0.12 };
// Measured on a laptop: warm p95 1.5 ms, max 5 ms, cold first scan 99 ms.
// Ceilings are ~30x / ~200x / ~50x that: a runner's noise never reaches them,
// one quadratic regex on a fixture does.
const LATENCY_GATES = { warmTotalP95Ms: 50, warmTotalMaxMs: 1000, coldFirstScanMs: 5000 };

const args = process.argv.slice(2);
const json = args.includes("--json");
const check = args.includes("--check");
const iterArg = args.indexOf("--iterations");
const iterations = iterArg >= 0 ? Number(args[iterArg + 1]) : 5;
if (!Number.isInteger(iterations) || iterations < 1) {
  console.error("--iterations takes a positive integer");
  process.exit(2);
}
if (!existsSync(DIST)) {
  console.error(`Missing ${DIST}. Build it first: npx turbo build --filter=@clawvet/shared`);
  process.exit(2);
}
const { scanSkill, getDataflowParserTimings } = await import(pathToFileURL(DIST).href);

const DIRS = [
  { dir: "malicious", label: 1 },
  { dir: "benign", label: 0 },
  { dir: "hard-negatives", label: 0 },
];

function loadSkill(dir, name) {
  const plain = resolve(HERE, dir, name, "SKILL.md");
  if (existsSync(plain)) return readFileSync(plain, "utf8");
  // Malicious fixtures are base64-encoded so the tree does not trip antivirus.
  return Buffer.from(readFileSync(plain + ".b64", "utf8"), "base64").toString("utf8");
}

const corpus = [];
for (const { dir, label } of DIRS) {
  for (const name of readdirSync(resolve(HERE, dir)).sort()) {
    corpus.push({ id: `${dir}/${name}`, label, content: loadSkill(dir, name) });
  }
}

let peakHeap = 0;
const sampleHeap = () => { peakHeap = Math.max(peakHeap, process.memoryUsage().heapUsed); };

async function scan(entry) {
  const result = await scanSkill(entry.content, { skipCache: true, timings: true });
  sampleHeap();
  return result;
}

// Cold pass: the first scan in the process pays the WASM runtime init, and the
// first skill with code in a language pays that grammar's load.
const scores = new Map();
const coldStart = performance.now();
let coldFirstScanMs;
for (const entry of corpus) {
  const result = await scan(entry);
  coldFirstScanMs ??= result.timings.totalMs;
  scores.set(entry.id, result.riskScore);
}
const coldCorpusMs = performance.now() - coldStart;
const parser = getDataflowParserTimings();

// Warm passes: everything loaded and JIT-compiled. Scores must not move.
const warmTotals = [];
const warmPasses = {};
let nondeterministic = [];
for (let i = 0; i < iterations; i++) {
  for (const entry of corpus) {
    const result = await scan(entry);
    if (result.riskScore !== scores.get(entry.id)) nondeterministic.push(entry.id);
    warmTotals.push(result.timings.totalMs);
    for (const [pass, ms] of Object.entries(result.timings.passes)) (warmPasses[pass] ??= []).push(ms);
  }
}
nondeterministic = [...new Set(nondeterministic)];

function quantile(sorted, q) {
  // Nearest-rank: the reported value is one that was actually measured.
  return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1))];
}
function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const round = (n) => Math.round(n * 1000) / 1000;
  return { n: sorted.length, p50: round(quantile(sorted, 0.5)), p95: round(quantile(sorted, 0.95)), max: round(sorted[sorted.length - 1]) };
}

let tp = 0, fp = 0, tn = 0, fn = 0;
const misses = [], falseAlarms = [];
for (const entry of corpus) {
  const flagged = scores.get(entry.id) >= THRESHOLD;
  if (entry.label && flagged) tp++;
  else if (entry.label) { fn++; misses.push(entry.id); }
  else if (flagged) { fp++; falseAlarms.push(entry.id); }
  else tn++;
}
const ratio = (a, b) => (b ? Math.round((a / b) * 1000) / 1000 : 0);
const precision = ratio(tp, tp + fp);
const recall = ratio(tp, tp + fn);
const quality = {
  threshold: THRESHOLD, tp, fp, tn, fn, precision, recall,
  fpr: ratio(fp, fp + tn),
  f1: ratio(2 * tp, 2 * tp + fp + fn),
  misses, falseAlarms,
};

const mb = (bytes) => Math.round((bytes / 1024 / 1024) * 10) / 10;
const ms = (n) => (n === undefined ? undefined : Math.round(n * 1000) / 1000);
const PASS_ORDER = ["parseSkill", "staticAnalysis", "metadata", "semantic", "dependencies", "typosquat", "dataflow", "context", "riskScore", "capabilities"];
const performanceReport = {
  corpus: corpus.length,
  warmIterations: iterations,
  cold: {
    firstScanMs: ms(coldFirstScanMs),
    corpusMs: ms(coldCorpusMs),
    wasmInitMs: ms(parser.initMs),
    grammarLoadMs: Object.fromEntries(Object.entries(parser.grammars).sort().map(([name, g]) => [name, ms(g.loadMs)])),
  },
  warm: {
    totalMs: stats(warmTotals),
    passes: Object.fromEntries(PASS_ORDER.filter((p) => warmPasses[p]).map((p) => [p, stats(warmPasses[p])])),
  },
  memory: {
    // maxRSS is the kernel's high-water mark for the whole process.
    peakRssMb: mb(process.resourceUsage().maxRSS * 1024),
    // Sampled after each scan, so a spike inside one scan can be missed.
    peakHeapUsedMb: mb(peakHeap),
  },
};

const failures = [];
if (precision < QUALITY_GATES.precision) failures.push(`precision ${precision} < ${QUALITY_GATES.precision}`);
if (recall < QUALITY_GATES.recall) failures.push(`recall ${recall} < ${QUALITY_GATES.recall}`);
if (quality.f1 < QUALITY_GATES.f1) failures.push(`F1 ${quality.f1} < ${QUALITY_GATES.f1}`);
if (quality.fpr > QUALITY_GATES.maxFpr) failures.push(`FPR ${quality.fpr} > ${QUALITY_GATES.maxFpr}`);
const warm = performanceReport.warm.totalMs;
if (warm.p95 > LATENCY_GATES.warmTotalP95Ms) failures.push(`warm p95 ${warm.p95} ms > ${LATENCY_GATES.warmTotalP95Ms} ms`);
if (warm.max > LATENCY_GATES.warmTotalMaxMs) failures.push(`warm max ${warm.max} ms > ${LATENCY_GATES.warmTotalMaxMs} ms`);
if (coldFirstScanMs > LATENCY_GATES.coldFirstScanMs) failures.push(`cold first scan ${ms(coldFirstScanMs)} ms > ${LATENCY_GATES.coldFirstScanMs} ms`);
if (nondeterministic.length) failures.push(`scores changed between passes: ${nondeterministic.join(", ")}`);

const report = {
  node: process.version,
  quality,
  performance: performanceReport,
  gates: { quality: QUALITY_GATES, latency: LATENCY_GATES },
  failures,
};

if (json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  const f = (n) => n.toFixed(3);
  const row = (name, s) => `  ${name.padEnd(15)} ${f(s.p50).padStart(9)} ${f(s.p95).padStart(9)} ${f(s.max).padStart(9)}`;
  const lines = [
    `ClawVet paired benchmark: ${corpus.length} skills, threshold ${THRESHOLD}, node ${process.version}`,
    "",
    "Quality (measured)",
    `  confusion   TP=${tp} FP=${fp} TN=${tn} FN=${fn}`,
    `  precision   ${f(precision)}`,
    `  recall      ${f(recall)}`,
    `  FPR         ${f(quality.fpr)}`,
    `  F1          ${f(quality.f1)}`,
    `  misses      ${misses.join(", ") || "none"}`,
    `  false alarms ${falseAlarms.join(", ") || "none"}`,
    "",
    "Cold (measured, first pass in a fresh process)",
    `  first scan        ${f(coldFirstScanMs)} ms`,
    `  whole corpus      ${f(coldCorpusMs)} ms`,
    `  WASM init         ${parser.initMs === undefined ? "n/a" : `${f(parser.initMs)} ms`}`,
    ...Object.entries(performanceReport.cold.grammarLoadMs).map(([name, v]) => `  grammar ${name.padEnd(10)}${f(v).padStart(8)} ms`),
    "",
    `Warm per scan, ms (measured, ${iterations} passes x ${corpus.length} skills)`,
    `  ${"".padEnd(15)} ${"p50".padStart(9)} ${"p95".padStart(9)} ${"max".padStart(9)}`,
    row("total", warm),
    ...Object.entries(performanceReport.warm.passes).map(([pass, s]) => row(pass, s)),
    "",
    "Memory (measured)",
    `  peak RSS          ${performanceReport.memory.peakRssMb} MB`,
    `  peak JS heap      ${performanceReport.memory.peakHeapUsedMb} MB (sampled after each scan)`,
    "",
    failures.length ? `FAIL\n${failures.map((x) => `  - ${x}`).join("\n")}` : "All gates pass.",
  ];
  console.log(lines.join("\n"));
}

if (check && failures.length) process.exitCode = 1;
