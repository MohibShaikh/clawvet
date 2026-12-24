import type { Finding, ScanResult, Severity } from "@clawvet/shared";
import type { AssemblyIssue, AssemblyResult } from "./assemble.js";
import { BLOCK_AT } from "./decide.js";
import { plainGap, plainTitle } from "./plain-words.js";
import type { RuleId } from "./policy.js";

// What a report says, as opposed to what the install gate does (decide.ts). A
// gate has to stop at "could not tell". A report can say so and let the reader
// carry on, so only signs of an attack fail a build here. The terminal, JSON,
// the PR comment and the library all show this one shape.

/** attack: signs of one. review: something to read first. clear: nothing found, which is not proof of anything. */
export type OutcomeLevel = "attack" | "review" | "clear";
export interface Place { file: string; line?: number }
/** One thing to look at. `what` and `check` are ClawVet's words. `code` and file names come from the skill: untrusted, with control characters removed. */
export interface OutcomeItem { what: string; check: string; severity: "critical" | "high" | "medium" | "low"; places: Place[]; morePlaces: number; code?: string }
export interface Outcome {
  level: OutcomeLevel;
  title: string;
  /** Worst first. Every critical and high finding is in here, and every key sent over the network. Repeats merged. */
  items: OutcomeItem[];
  /** Parts ClawVet could not follow, merged by reason. */
  notChecked: { why: string; places: Place[]; morePlaces: number }[];
  /** The other findings, which are only counted. */
  minor: number;
}
export const OUTCOME_TITLES: Record<OutcomeLevel, string> = { attack: "Signs of an attack", review: "Review before installing", clear: "Nothing found" };
/** The title of a review with nothing risky in it, only parts ClawVet could not follow (onlyUnchecked). */
export const UNCHECKED_TITLE = "Could not check everything";

// Code that is fetched and run, hidden, or built while running. The other gaps
// say ClawVet could not follow something, and good skills have plenty of those.
const FETCHED = "Do not install it unless you trust who controls that address.";
const ATTACK_SHAPES: Partial<Record<RuleId, [what: string, check: string]>> = {
  "pipe-to-shell": ["Downloads code and runs it", FETCHED],
  "download-and-run": ["Downloads code and runs it", FETCHED],
  "download-executed": ["Runs a file it downloads", FETCHED],
  "download-followed": ["Follows instructions it downloads", FETCHED],
  "encoded": ["Runs encoded code", "Decode it and read it first."],
  "remote-target": ["Runs code from another site", FETCHED],
  "remote-module": ["Loads code from another site", FETCHED],
  "remote-import": ["Loads code from another site", FETCHED],
  "symlink-escape": ["Links to files outside itself", "Check what the link points to."],
  "untrusted-package-source": ["Installs packages from a bare IP address", FETCHED],
  "eval": ["Runs code it builds while running", "Check where that code comes from."],
};
// Gaps that name something to read, not just a part ClawVet could not follow.
const WORTH_READING = new Set<RuleId>(["remote-instructions", "plain-http-package-source", "compiled-python", "decoy-path", "changelog-command", "downloaded-missing-script"]);
export const isRisky = (gap: AssemblyIssue) => Object.hasOwn(ATTACK_SHAPES, gap.rule);
/** Whether these gaps only say that ClawVet could not follow something, which many good skills have. */
export const onlyUnchecked = (gaps: AssemblyIssue[]) => gaps.length > 0 && !gaps.some((gap) => isRisky(gap) || WORTH_READING.has(gap.rule));
const CHECKS: Record<string, string> = {
  credential_theft: "Check that it needs this, and where it sends what it reads.",
  data_exfiltration: "Check what it sends and who receives it.",
  remote_code_execution: "Check what it runs and where that comes from.",
  code_execution: "Check what it runs and where that comes from.",
  prompt_injection: "Read this text as if a stranger wrote it to your agent.",
  social_engineering: "Check that you would do this if a stranger asked.",
  obfuscation: "Decode it and read it first.",
  persistence: "Check that you want this to keep running or stay in place.",
  privilege_escalation: "Check that it needs these rights.",
  file_system: "Check which files it changes or deletes.",
  network: "Check that you know this address.",
  typosquatting: "Check that this is the package you meant.",
  dependency_risk: "Check that this is the package you meant.",
};
// Nearly every skill that calls an API sends that API its key, and so does one
// that steals it. The reader can tell which from the name of the site.
const KEY_SENT = "Sensitive data flows to a network send";
export const SENDS_KEY = "Sends a key or password over the network";
const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const PLACES = 3;

/** Text from a skill, fit to print: it picks its file names and code, and hosts show them. */
export const plain = (text: string, max: number) => {
  let out = "";
  for (const char of text) {
    const code = char.codePointAt(0)!;
    // Controls, and the marks that reorder or hide text.
    out += code < 32 || (code >= 127 && code < 160) || (code >= 0x200b && code <= 0x200f) || (code >= 0x2028 && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || code === 0xfeff ? " " : char;
    if (out.length >= max) break;
  }
  return out.trim();
};

type Result = ScanResult & { coverage?: AssemblyResult["coverage"]; semantic?: { verdict?: string; why?: string } };

// Dataflow writes "file:4 os.dup2" or "file:4 env KEY -> :9 fetch", counting lines
// from the start of a code block. The places next to it have the real lines.
const codeOf = (f: Finding) => {
  if (f.analysisPass !== "dataflow" || !f.evidence) return f.evidence;
  const isLine = (word: string) => { const at = word.lastIndexOf(":"); return at >= 0 && Number(word.slice(at + 1)) > 0; };
  const words = f.evidence.split(" "), start = words.findIndex(isLine);
  return words.slice(start + 1).filter((word, i, rest) => !(rest[i - 1] === "->" && isLine(word))).join(" ");
};

/** "api.example.com, other.example". An address that could not be read comes first: it is the one to look for. */
const sitesOf = (f: Finding) => {
  const known = (f.sentTo ?? []).filter((site) => site !== "unknown"), shown = known.slice(0, 5);
  if (!known.length || f.sentTo?.includes("unknown")) shown.unshift("an address ClawVet could not read");
  if (known.length > 5) shown.push(`${known.length - 5} more`);
  return shown.join(", ");
};
const keysOf = ({ keys = [] }: Finding) => keys.slice(0, 5).join(" and ") + (keys.length > 5 ? ` and ${keys.length - 5} more` : "");
/** "API_KEY to api.example.com", for a key sent over the network. */
const keySent = (f: Finding) => `${keysOf(f) || f.evidence?.split(" env ")[1]?.split(" ")[0] || "A key"} to ${sitesOf(f)}`;
/** What a send that counts as an attack carries, and where it goes. */
const sendOf = (f: Finding) => {
  const code = codeOf(f) ?? "", oneKey = code.startsWith("env ") || code.startsWith("shell.secret.");
  if (oneKey && f.keys && f.keys.length > 1) return keySent(f);
  // A private file or the whole environment is the worse part, so it stays first.
  return `${code}${!oneKey && f.keys?.length ? `, with ${keysOf(f)}` : ""} -> ${sitesOf(f)}`;
};

export function scanOutcome(result: Result): Outcome {
  const gaps: AssemblyIssue[] = [...(result.coverage?.issues ?? []), ...(result.coverage?.warnings ?? [])];
  const files = result.coverage?.files ?? [];
  const place = (f: Finding): Place[] => {
    if (!f.lineNumber) return [];
    const file = files.find((x) => f.lineNumber! >= x.startLine && f.lineNumber! <= x.endLine);
    return [{ file: plain(file?.path ?? "SKILL.md", 200), line: f.lineNumber - (file?.startLine ?? 1) + 1 }];
  };
  const items = new Map<string, OutcomeItem>();
  const listed = new Set<string>();
  const add = (into: { places: Place[]; morePlaces: number }, places: Place[]) => {
    for (const p of places) {
      if (into.places.some((x) => x.file === p.file && x.line === p.line)) continue;
      if (into.places.length < PLACES) into.places.push(p); else into.morePlaces++;
    }
  };
  const item = (what: string, check: string, severity: Severity, places: Place[], code?: string, sent?: string) => {
    let entry = items.get(what);
    if (!entry) items.set(what, entry = { what, check, severity, places: [], morePlaces: 0, ...(code && !sent ? { code: plain(code, 160) } : {}) });
    // Another check may have found the same thing first, without the site.
    // Compared whole: two long sends can differ only in where they end up.
    if (sent && !listed.has(`${what}\n${sent}`)) {
      listed.add(`${what}\n${sent}`);
      entry.code = plain(entry.code ? `${entry.code}; ${sent}` : sent, 1000);
    }
    if (RANK[severity] < RANK[entry.severity]) entry.severity = severity;
    add(entry, places);
  };

  let attack = false, minor = 0;
  const keys: string[] = [];
  for (const f of result.findings) {
    if (f.disqualifying || f.severity === "critical") attack = true;
    if (f.disqualifying || RANK[f.severity] <= RANK.high) item(plainTitle(f.title), CHECKS[f.category] ?? "Read the lines it points to.", f.disqualifying ? "critical" : f.severity, place(f), codeOf(f), f.sentTo && sendOf(f));
    else if (f.title === KEY_SENT) {
      keys.push(keySent(f));
      item(SENDS_KEY, "Check that each site is the one the key belongs to.", "medium", place(f));
      items.get(SENDS_KEY)!.code = plain([...new Set(keys)].join("; "), 1000);
    }
    else minor++;
  }
  const unread = new Map<string, Outcome["notChecked"][number]>();
  for (const gap of gaps) {
    const at: Place = { file: plain(gap.source ?? gap.path, 200), ...(gap.line ? { line: gap.line } : {}) };
    const shape = ATTACK_SHAPES[gap.rule];
    if (shape) {
      attack = true;
      // The rules often have a critical finding on the same line already. Say it once.
      const said = [...items.values()].some((x) => x.severity === "critical" && at.line && x.places.some((p) => p.file === at.file && p.line === at.line));
      if (!said) item(shape[0], shape[1], "critical", [at]);
      continue;
    }
    const why = plainGap(gap.rule, gap.reason);
    let entry = unread.get(why);
    if (!entry) unread.set(why, entry = { why, places: [], morePlaces: 0 });
    add(entry, [gap.source ? { file: plain(gap.path, 200) } : at]);
  }
  if (result.semantic?.verdict === "malicious") { attack = true; if (!items.size) item("The AI judge found hostile behaviour", "Read the whole skill before you decide.", "critical", []); }
  if (result.riskScore >= BLOCK_AT) { attack = true; if (!items.size) item("Many smaller warnings add up to a high risk score", "Read the full list with --all.", "critical", []); }
  if (!attack && result.semantic?.verdict === "suspicious") item("The AI judge was not satisfied", "Read the whole skill before you decide.", "high", []);

  const unsettled = result.status === "failed" || result.recommendation !== "approve";
  // An audit entry that could not be read has only its summary to say why.
  if (unsettled && !unread.size && result.summary && !items.size) unread.set("", { why: plain(result.summary, 300), places: [], morePlaces: 0 });
  if (!attack && !items.size && unsettled && !unread.size) item("Several smaller warnings", "Read the full list with --all.", "medium", []);
  const level: OutcomeLevel = attack ? "attack" : items.size || unsettled ? "review" : "clear";
  return { level, title: level === "review" && !items.size && onlyUnchecked(gaps) ? UNCHECKED_TITLE : OUTCOME_TITLES[level], items: [...items.values()].sort((a, b) => RANK[a.severity] - RANK[b.severity]), notChecked: [...unread.values()], minor };
}
