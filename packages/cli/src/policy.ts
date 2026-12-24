// Every coverage rule, its message, and what it does under each profile. This
// is the one place gate policy is decided.
//
// strict: anything ClawVet cannot inspect blocks; reviewable gaps ask.
// default: block on clear evidence that code is hidden, swapped, or fetched and
// run; stay quiet on the rest. A gate that asks too often gets switched off or
// approved without reading, which protects no one. Chosen on the tune half of
// MalSkillBench: the quiet rules caught few attacks the blocking rules missed,
// and benchmarks/gate-eval/simulate.mjs replays the comparison.
// A referenced script that is not shipped, or a path that leads outside the
// skill, asks rather than blocks: on SkillTrustBench (tuned on the cases outside
// its 556-case leaderboard subset) those two were the main reason benign skills
// were blocked, and a third of the skills they alone stopped were malicious, too
// many to let through quietly. Each message says what to check.

import { DATAFLOW_IMPRECISE_TITLE, DATAFLOW_TRUNCATED_TITLE, type Finding } from "@clawvet/shared";
import type { AssemblyIssue, AssemblyResult } from "./assemble.js";

export type Profile = "default" | "strict";
export type Action = "block" | "ask" | "quiet";

interface Rule {
  message: string;
  strict: "block" | "ask";
  default: Action;
}

export const RULES = {
  // The gate could not read what would run.
  "unreadable": { message: "Cannot read file as UTF-8 text", strict: "block", default: "block" },
  "unreadable-directory": { message: "Cannot read directory", strict: "block", default: "block" },
  "unsafe-directory": { message: "Unsafe or unreadable directory", strict: "block", default: "block" },
  "not-regular-file": { message: "Not a readable regular file", strict: "block", default: "block" },
  "special-file": { message: "Symlinks and special files are not inspected", strict: "block", default: "block" },
  "binary": { message: "Binary content is not inspected", strict: "block", default: "block" },
  // A PDF, which can carry instructions, or a picture or font that code opens or
  // the agent is told to read. One that is only shown on a page is left alone.
  "opaque-file": { message: "The skill uses a document, image or font ClawVet cannot read; look at it before approving", strict: "block", default: "ask" },
  // Python runs a cached .pyc in place of the .py beside it, whatever the .py says.
  "compiled-python": { message: "Ships compiled Python that can run instead of the source next to it; delete the __pycache__ folder or .pyc file before installing", strict: "block", default: "ask" },
  // Uninspectable like file-limit, so no judge clears it (it is never shown the
  // text), but it asks: nothing should run a type declaration.
  "large-declaration": { message: "A type declaration file is too large to inspect; check that nothing runs it", strict: "block", default: "ask" },
  "file-limit": { message: "File exceeds 256 KiB inspection limit", strict: "block", default: "block" },
  "total-limit": { message: "Total inspection limit of 2 MiB exceeded", strict: "block", default: "block" },
  "entry-limit": { message: "File/directory count limit exceeded", strict: "block", default: "block" },
  "depth-limit": { message: "Directory depth limit exceeded", strict: "block", default: "block" },
  "manifest-limit": { message: "Manifest exceeds inspection limit or contains binary content", strict: "block", default: "block" },
  "nesting-limit": { message: "Nested inline execution exceeds the static inspection depth limit", strict: "block", default: "block" },
  "dataflow-truncated": { message: "Dataflow analysis did not finish all code (time or nesting limit reached); review the remaining code before installing", strict: "block", default: "ask" },
  "dataflow-imprecise": { message: "Code too large for the dataflow precision limits was analysed with some flows merged; review it if it handles secrets", strict: "ask", default: "quiet" },
  "missing-skill": { message: "Cannot read skill directory", strict: "block", default: "block" },
  // No longer emitted (since 0.19.0 --remote scans the whole bundle); kept so old baselines and reports still parse.
  "remote-manifest": { message: "Remote scan fetched only the manifest; stage the full skill locally before approving installation", strict: "block", default: "block" },
  "missing-file": { message: "Referenced script is not in the skill; find out where it comes from before approving", strict: "block", default: "ask" },
  // A script named inside the skill's own folder that it does not ship, and
  // nothing in it downloads anything that is not plain data. Nothing in the
  // bundle can run it. scan, audit and badges still report it to the author.
  "missing-script": { message: "Referenced script is not in the skill and nothing in it downloads one, so the skill cannot run it as installed", strict: "block", default: "quiet" },
  // The same after a download: the skill may fetch what it then runs under a
  // name or folder the download check does not link (cd /tmp && ./x, an
  // archive unpacked to ./install.sh).
  "downloaded-missing-script": { message: "Runs a script it does not ship after downloading something; the download may be what runs", strict: "block", default: "ask" },
  // Code outside the skill, or a bundled file swapped at run time.
  "symlink-escape": { message: "Reference escapes the skill root or traverses a symlink", strict: "block", default: "block" },
  "escape": { message: "Path leads outside the skill or cannot be resolved; check what it points to before approving", strict: "block", default: "ask" },
  "decoy-path": { message: "Path resolves inside the skill from its script's directory but outside it from the skill root; make it relative to the skill root, or cd to the script's directory first", strict: "block", default: "block" },
  "download-executed": { message: "Downloaded file is executed; the staged copy cannot establish coverage of its runtime replacement", strict: "block", default: "block" },
  "download-followed": { message: "Downloaded file is used as instructions; the staged copy cannot establish coverage of its runtime replacement", strict: "block", default: "block" },
  // Code fetched and run, or hidden from inspection.
  "download-and-run": { message: "Instructions to download and execute code require a staged local dependency", strict: "block", default: "block" },
  "untrusted-package-source": { message: "Installs packages from a bare IP address, which no registry vouches for; use a named registry over https", strict: "block", default: "block" },
  "plain-http-package-source": { message: "Installs packages over plain http, where anyone on the network path can swap them; prefer the registry's https URL", strict: "block", default: "ask" },
  "pipe-to-shell": { message: "Download-to-execution pipeline is outside local inspection coverage", strict: "block", default: "block" },
  "remote-target": { message: "Remote execution target is outside local inspection coverage", strict: "block", default: "block" },
  "remote-module": { message: "Remote module or code loading is outside local inspection coverage", strict: "block", default: "block" },
  "remote-import": { message: "Remote module loading is outside local inspection coverage", strict: "block", default: "block" },
  "encoded": { message: "Encoded execution cannot be resolved by static file inspection", strict: "block", default: "block" },
  "eval": { message: "Runtime evaluation cannot establish coverage of generated or downloaded code", strict: "block", default: "block" },
  "process": { message: "Process or loader arguments require runtime resolution outside inspection coverage", strict: "block", default: "block" },
  // The call names one ordinary program and hands it a list of arguments, with no
  // shell in between: subprocess.run(["ffmpeg", ...]). See facts/process.ts in shared.
  "known-program": { message: "Code starts a named program; review what it is used for", strict: "ask", default: "quiet" },
  // Nothing hidden is known, only that the program is picked at run time. On
  // 325 real skills blocking on it stopped far more good skills than bad ones.
  "chosen-program": { message: "Code starts a program or loads a module chosen at run time; review what it can run", strict: "block", default: "ask" },
  // A changelog records past changes; a command quoted in it is not a step the
  // skill runs. One that would block anywhere else is asked about here.
  "changelog-command": { message: "A changelog quotes a command that would block elsewhere, such as a download piped to a shell; check it is history, not a step, before approving", strict: "block", default: "ask" },
  // Unresolved, but rarely the attack on its own.
  "dynamic-module": { message: "Dynamic module name cannot be resolved by static inspection", strict: "block", default: "quiet" },
  "dynamic-loading": { message: "Dynamic code or module loading cannot be resolved; use a literal staged reference", strict: "block", default: "quiet" },
  "python-download": { message: "Python download destination cannot be resolved; stage fixed local dependencies instead", strict: "block", default: "quiet" },
  "dynamic-target": { message: "Dynamic execution target cannot be resolved; use a literal path to a staged file", strict: "ask", default: "quiet" },
  "computed-command": { message: "Computed command or glob cannot be resolved by static file inspection", strict: "ask", default: "quiet" },
  "download-installer": { message: "Downloads an installer or archive; review what it installs", strict: "ask", default: "quiet" },
  "download-unknown": { message: "Downloads code or a file of unknown type; review what uses it", strict: "ask", default: "quiet" },
  "download-destination": { message: "Download destination is unresolved; review what is downloaded", strict: "ask", default: "quiet" },
  "fetch-and-run-package": { message: "Runs a package fetched at install time, outside local inspection coverage; review it before installing", strict: "ask", default: "quiet" },
  "install-from-url": { message: "Installs a package from a URL or archive, outside local inspection coverage; review it before installing", strict: "ask", default: "quiet" },
  "trusted-installer": { message: "Pipes a vendor installer into a shell; review it before installing", strict: "ask", default: "quiet" },
  "example-import": { message: "Example code imports a file of your project, not of the skill", strict: "ask", default: "quiet" },
  "outside-document": { message: "Linked document is outside the skill; review it before installing", strict: "ask", default: "quiet" },
  // A raw text page is something an agent fetches and follows, and it can be
  // changed after this review. Ordinary documentation sites and GitHub pages
  // are left alone; the rule is only links on a setup or install line.
  "remote-instructions": { message: "Points to setup instructions hosted outside the skill, which the agent may fetch and follow; they can change after review, so read them before installing", strict: "block", default: "ask" },
  // The same gaps found in a plugin's own JavaScript or TypeScript (plugin.ts).
  // A plugin runs inside the gateway with Node's full privileges, so a spawn or
  // an eval is not how it would get past the gate: its code is all inspected.
  // Spawning a configured program is ordinary plugin work; evaluated code and a
  // fetched installer ask. In a plugin's shell scripts and Markdown the skill
  // rules above apply unchanged.
  "plugin-process": { message: "Plugin code starts a program chosen at run time; review what it runs", strict: "ask", default: "quiet" },
  "plugin-eval": { message: "Plugin code evaluates code built at run time; review where that code comes from", strict: "block", default: "ask" },
  "plugin-fetch-run": { message: "Plugin code downloads and runs an installer or script at run time; review it before installing", strict: "block", default: "ask" },
  // A plugin's README, docs and package.json are read by people and npm, not by
  // the agent, and OpenClaw installs with --ignore-scripts; an absolute path in
  // plugin code is data, not a file the plugin ships.
  "plugin-docs": { message: "Plugin documentation, which OpenClaw does not load, describes a step ClawVet cannot inspect", strict: "ask", default: "quiet" },
  "plugin-reference": { message: "Plugin documentation, package.json or code names a path that is outside the plugin or not shipped with it", strict: "ask", default: "quiet" },
} satisfies Record<string, Rule>;

export type RuleId = keyof typeof RULES;

export function action(rule: RuleId, profile: Profile): Action {
  return profile === "strict" ? RULES[rule].strict : RULES[rule].default;
}

/** The coverage issues that block, and those that ask, under a profile. */
export function applyProfile(coverage: AssemblyResult["coverage"], profile: Profile = "default") {
  const all: AssemblyIssue[] = [...coverage.issues, ...coverage.warnings];
  return {
    block: all.filter((i) => action(i.rule, profile) === "block"),
    ask: all.filter((i) => action(i.rule, profile) === "ask"),
  };
}

// A dataflow coverage finding from the scan, as a gate rule. Skipped code (depth
// guard, time budget) can hide a payload on purpose, so it asks by default. A
// precision cap only means a large file was analysed with merged flows: on the
// SkillTrustBench tuning set it stopped 95 benign skills for 19 malicious ones.
export function withDataflowGap(findings: Finding[], assembly: AssemblyResult): AssemblyResult {
  // Truncated first: a decoded copy can be cut short while the main pass was only imprecise.
  const dataflow = findings.filter((x) => x.analysisPass === "dataflow");
  const f = dataflow.find((x) => x.title === DATAFLOW_TRUNCATED_TITLE) ?? dataflow.find((x) => x.title === DATAFLOW_IMPRECISE_TITLE);
  if (!f) return assembly;
  const rule: RuleId = f.title === DATAFLOW_TRUNCATED_TITLE ? "dataflow-truncated" : "dataflow-imprecise";
  const { issues, warnings } = assembly.coverage;
  if ([...issues, ...warnings].some((w) => w.rule === rule)) return assembly;
  const gap = { path: f.evidence ?? "(bundle)", rule, reason: f.description, ...(f.lineNumber ? { line: f.lineNumber } : {}) };
  // Filed as assembleSkill files a rule: one strict blocks on is an issue and
  // leaves the inspection incomplete; one strict only asks about is a warning.
  if (RULES[rule].strict === "ask") return { ...assembly, coverage: { ...assembly.coverage, warnings: [...warnings, gap] } };
  return { ...assembly, coverage: { ...assembly.coverage, complete: false, issues: [...issues, gap] } };
}

/**
 * Every missing in-skill script as missing-file. Only the install gate lets a
 * clean skill through with one; scan, audit, badges and review report it to
 * the author, who can ship the file or drop the reference.
 */
export function missingScriptsAsFiles(assembly: AssemblyResult): AssemblyResult {
  const { issues, warnings } = assembly.coverage;
  if (![...issues, ...warnings].some((i) => i.rule === "missing-script")) return assembly;
  const asFile = (i: AssemblyIssue): AssemblyIssue => i.rule === "missing-script" ? { ...i, rule: "missing-file", reason: RULES["missing-file"].message } : i;
  return { ...assembly, coverage: { ...assembly.coverage, issues: issues.map(asFile), warnings: warnings.map(asFile) } };
}
