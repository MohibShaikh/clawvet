#!/usr/bin/env node
// Compares a scoreboard run on the tuning sets with the committed baseline in
// benchmarks/scorecard-baseline.json, and fails if any metric got worse.
//
//   node scripts/bench-scoreboard.mjs            # writes docs/scoreboard.json
//   node scripts/scorecard.mjs                   # compare it with the baseline
//   node scripts/scorecard.mjs path/to/scoreboard.json
//   node scripts/scorecard.mjs --update          # move the baseline to this run
//   node scripts/scorecard.mjs --update --accept msb.benign.stoppedPct,...
//
// Every metric is printed on every run, so a gain on one cannot hide a loss on
// another. Quality metrics come from a static scan and repeat exactly on the
// same commit, so any change is real and none is tolerated. Stage runtimes are
// wall-clock on a shared machine and get RUNTIME_SLACK. --update refuses a
// worse metric unless --accept names it, so a trade-off is a decision someone
// wrote down, not drift.
//
// The baseline holds aggregate numbers only, like docs/scoreboard.json. The
// held-out halves are never part of it. Regex counts are not here: the
// ratchet in apps/api/test/regex-ratchet.test.ts pins them exactly in CI.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(REPO, "benchmarks/scorecard-baseline.json");
const RUNTIME_SLACK = 0.25;

const argv = process.argv.slice(2);
const update = argv.includes("--update");
const acceptAt = argv.indexOf("--accept");
const accepted = new Set(acceptAt >= 0 ? argv[acceptAt + 1].split(",") : []);
const input = argv.find((a, i) => !a.startsWith("--") && argv[i - 1] !== "--accept") ?? join(REPO, "docs/scoreboard.json");

// [key, path into scoreboard.json, better direction, kind]
const METRICS = [
  ["stb.maliciousRecall", "skillTrustBench.metrics.maliciousRecall", "up"],
  ["stb.macroF1", "skillTrustBench.metrics.macroF1", "up"],
  ["stb.normalFlagged", "skillTrustBench.metrics.normalFlagged", "down"],
  ...["CI", "PI", "MIXED", "WILD"].flatMap((c) => [
    [`msb.${c}.stoppedPct`, `malSkillBench.result.tune.all.${c}.stoppedPct`, "up"],
    [`msb.${c}.blockedPct`, `malSkillBench.result.tune.all.${c}.blockedPct`, "up"],
  ]),
  ["msb.benign.stoppedPct", "malSkillBench.result.tune.all.benign.stoppedPct", "down"],
  ["msb.benign.blockedPct", "malSkillBench.result.tune.all.benign.blockedPct", "down"],
  ["clawhub.gateStoppedPct", "clawHubUpdates.gateStoppedPct", "down"],
  ["clawhub.gateBlockedPct", "clawHubUpdates.gateBlockedPct", "down"],
  ["clawhub.updatesAskingPct.quiet", "clawHubUpdates.updatesAskingPct.quiet", "down"],
  ["clawhub.updatesAskingPct.strict", "clawHubUpdates.updatesAskingPct.strict", "down"],
  ...["CI", "MIXED", "PI"].map((c) => [`rugpull.${c}.gateStoppedPct`, `malSkillBenchRugPulls.result.${c}.gateStoppedPct`, "up"]),
  ["seconds.skillTrustBenchTune", "runtimeSeconds.skillTrustBenchTune", "down", "runtime"],
  ["seconds.malSkillBench", "runtimeSeconds.malSkillBench", "down", "runtime"],
  ["seconds.capabilityDiff", "runtimeSeconds.capabilityDiff", "down", "runtime"],
];

const at = (obj, path) => path.split(".").reduce((o, k) => (o == null ? undefined : o[k]), obj);

if (!existsSync(input)) {
  console.error(`No scoreboard at ${input}. Run node scripts/bench-scoreboard.mjs first.`);
  process.exit(2);
}
const board = JSON.parse(readFileSync(input, "utf8"));
if (!String(at(board, "benchmarks.malSkillBench.split") ?? "").startsWith("tune half")) {
  console.error("This scoreboard includes the MalSkillBench test half. The scorecard compares tuning runs only.");
  process.exit(2);
}
const runtime = { ...board.runtimeSeconds };
const values = Object.fromEntries(METRICS.map(([key, path]) => [key, path.startsWith("runtimeSeconds.") ? at(runtime, path.slice("runtimeSeconds.".length)) : at(board.benchmarks, path)]));

const baseline = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")) : null;
const worse = [];
const rows = METRICS.map(([key, , dir, kind]) => {
  const now = values[key];
  const was = baseline?.metrics[key];
  if (now === undefined) return [key, was, now, "missing"];
  if (was === undefined) return [key, was, now, "new"];
  const delta = dir === "up" ? now - was : was - now; // positive is better
  const slack = kind === "runtime" ? was * RUNTIME_SLACK : 0;
  const verdict = delta < -slack ? "WORSE" : delta > 0 ? "better" : delta < 0 ? "noise" : "same";
  if (verdict === "WORSE") worse.push(key);
  return [key, was, now, verdict];
});

const width = Math.max(...rows.map(([k]) => k.length));
console.log(`scorecard: ${board.clawvet.commit.slice(0, 12)}${board.clawvet.dirty ? " (dirty)" : ""} against ${baseline ? baseline.commit.slice(0, 12) : "no baseline"}`);
for (const [key, was, now, verdict] of rows) {
  console.log(`  ${key.padEnd(width)}  ${String(was ?? "-").padStart(8)} -> ${String(now ?? "-").padStart(8)}  ${verdict}`);
}

const missing = rows.filter(([, , , v]) => v === "missing").map(([k]) => k);
if (missing.length) {
  console.error(`missing from the scoreboard: ${missing.join(", ")}. Run every stage (no --only).`);
  process.exit(1);
}
if (update) {
  const unaccepted = worse.filter((k) => !accepted.has(k));
  if (unaccepted.length) {
    console.error(`refusing to move the baseline: worse on ${unaccepted.join(", ")}. Name them with --accept if the trade-off is deliberate.`);
    process.exit(1);
  }
  if (board.clawvet.dirty) {
    console.error("refusing to move the baseline to a dirty tree's run.");
    process.exit(1);
  }
  const next = {
    note: "Aggregate numbers from scripts/bench-scoreboard.mjs on the tuning sets. Compared by scripts/scorecard.mjs.",
    commit: board.clawvet.commit,
    measured: board.generatedAt,
    ...(worse.length ? { accepted: worse } : {}),
    metrics: values,
  };
  writeFileSync(BASELINE, `${JSON.stringify(next, null, 2)}\n`);
  console.log(`baseline moved to ${board.clawvet.commit.slice(0, 12)}${worse.length ? `, accepting ${worse.join(", ")}` : ""}`);
  process.exit(0);
}
if (!baseline) {
  console.error("No baseline yet. Create it with --update.");
  process.exit(1);
}
if (worse.length) {
  console.error(`worse than the baseline on ${worse.length}: ${worse.join(", ")}`);
  process.exit(1);
}
console.log("no metric got worse");
