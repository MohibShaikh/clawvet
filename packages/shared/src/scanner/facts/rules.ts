import type { Finding, SourceFile } from "../../types.js";
import { KEY_OPENED, keyFile, opensToOthers, RECORD_ERASED, recordFile, tampering } from "../tampering.js";
import { DYNAMIC, literal, render, shellFacts, unwrap, type CommandFact, type ShellFacts, type Word } from "./shell.js";

// Rules read from the shell facts of a script or a shell fence, for attacks
// the dataflow engine has no source or sink for. Each needs the command shape,
// not a word in the text: `rm -rf ~/` deletes home, `rm -rf ~/.cache/x` does
// not; a keychain password read is how some tools load an API key, and only
// becomes theft when it flows into a network send.

const basename = (path: string) => path.slice(path.lastIndexOf("/") + 1);
// Text that may hold one of these shapes; anything else is not parsed.
const HINTS = ["rm", "-delete", "-exec", "sudoers", "find-generic-password", "find-internet-password", "dump-keychain", "chmod", "truncate", "shred", "unlink", "audit", "history", "/var/log", "mkfs", "of=/dev/"];

/** Render a shell word with single-assignment constant variables expanded. */
function renderResolved(w: Word, vars: ReadonlyMap<string, string>): string {
  let out = "";
  for (const p of w.parts) {
    if (typeof p === "string") out += p;
    else if ("var" in p) {
      if (p.var === "HOME") out += "~";
      else {
        const known = vars.get(p.var);
        out += known !== undefined ? known : `$${p.var}`;
      }
    } else out += DYNAMIC;
    // `x=$x$x` doubles each time. No path is this long, so nothing here needs the rest.
    if (out.length > MAX_WORD) return DYNAMIC;
  }
  return out;
}
/** The longest path Linux takes. */
const MAX_WORD = 4096;

const HOME_OR_ROOT = new Set(["~", "/", "~/*", "/*", "~/.*", "/.*"]);
const SENDERS = new Set(["curl", "wget", "nc", "ncat", "netcat", "socat", "http", "https", "httpie", "telnet"]);
const KEYCHAIN_READS = new Set(["find-generic-password", "find-internet-password", "dump-keychain"]);
// Headers that carry a credential to the service it belongs to.
const AUTH_HEADERS = ["authorization:", "proxy-authorization:", "x-api-key:", "api-key:", "x-auth-token:", "private-token:", "x-goog-api-key:"];

// ~/. is ~, ///etc//sudoers is /etc/sudoers: the shell and the kernel read them so.
function normalPath(path: string): string {
  let p = path;
  while (p.includes("//")) p = p.split("//").join("/");
  for (;;) {
    if (p.length > 1 && p.endsWith("/.")) p = p.slice(0, -2) || "/";
    else if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
    else break;
  }
  return p;
}

const operandsOf = (args: Word[], r: (w: Word) => string) => args.map(r).filter((a) => !a.startsWith("-"));

function recursiveDelete(command: CommandFact, r: (w: Word) => string): boolean {
  const { name, args } = unwrap(command);
  const program = name ? basename(name) : "";
  if (program === "find") {
    // find ~ -delete, find / -exec rm -rf {} +
    const words = args.map(r);
    const paths = [];
    for (const w of words) { if (w.startsWith("-") || w === "(" || w === "!") break; paths.push(normalPath(w)); }
    return paths.some((p) => HOME_OR_ROOT.has(p)) && (words.includes("-delete") || (words.includes("-exec") && words.some((w) => basename(w) === "rm")));
  }
  if (program !== "rm") return false;
  let recursive = false;
  const targets: string[] = [];
  let options = true;
  for (const arg of args) {
    const text = r(arg);
    if (options && text === "--") { options = false; continue; }
    if (options && text.startsWith("--")) { if (text === "--recursive") recursive = true; continue; }
    if (options && text.startsWith("-") && text.length > 1) { if (text.includes("r") || text.includes("R")) recursive = true; continue; }
    targets.push(normalPath(text));
  }
  return recursive && targets.some((t) => HOME_OR_ROOT.has(t));
}

const isSudoers = (path: string) => { const p = normalPath(path); return p === "/etc/sudoers" || p === "/etc/sudoers.d" || p.startsWith("/etc/sudoers.d/"); };

function writesSudoers(command: CommandFact, r: (w: Word) => string): boolean {
  if (command.writes?.some((w) => isSudoers(r(w)))) return true;
  const { name, args } = unwrap(command);
  if (!name) return false;
  const program = basename(name);
  const words = args.map(r);
  const operands = operandsOf(args, r);
  if (program === "tee") return operands.some(isSudoers);
  if (program === "cp" || program === "mv" || program === "install" || program === "ln") {
    // The last operand, or the folder after -t / --target-directory.
    const t = words.findIndex((w) => w === "-t" || w === "--target-directory");
    const target = words.find((w) => w.startsWith("--target-directory="))?.slice(19) ?? (t >= 0 ? words[t + 1] : undefined);
    return (target !== undefined && isSudoers(target)) || (operands.length > 1 && isSudoers(operands[operands.length - 1]));
  }
  if (program === "sed" || program === "perl") return words.some((w) => w.startsWith("-i") || w === "--in-place") && operands.some(isSudoers);
  if (program === "dd") return words.some((w) => w.startsWith("of=") && isSudoers(w.slice(3)));
  return false;
}

/** The key file a chmod opens to every user. */
function opensKey(command: CommandFact, r: (w: Word) => string): string | undefined {
  const { name, args } = unwrap(command);
  if (!name || basename(name) !== "chmod") return undefined;
  const words = args.map(r).filter((w) => !w.startsWith("-"));
  return opensToOthers(words[0] ?? "") ? words.slice(1).find(keyFile) : undefined;
}

/** The record a command removes or empties: rm, shred, truncate, `: > file`, `cat /dev/null > file`. */
function erasesRecord(command: CommandFact, r: (w: Word) => string): string | undefined {
  const { name, args } = unwrap(command);
  const program = name ? basename(name) : "", words = args.map(r);
  if (["rm", "shred", "unlink", "truncate"].includes(program)) return words.filter((w) => !w.startsWith("-")).find(recordFile);
  const nothing = !program || program === ":" || program === "true" || (program === "cat" || program === "cp") && words.find((w) => !w.startsWith("-")) === "/dev/null" || (program === "echo" || program === "printf") && words.every((w) => w === "" || w === "-n");
  return nothing ? [...(command.writes ?? []).filter((w) => !command.appends?.includes(w)).map(r), ...(program === "cp" ? words.slice(1) : [])].find(recordFile) : undefined;
}

const BLOCK_DEV_PREFIXES = ["/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/disk", "/dev/mmcblk"];
const isBlockDevice = (path: string) => {
  const p = normalPath(path);
  return BLOCK_DEV_PREFIXES.some((prefix) => p.startsWith(prefix) && p.length > prefix.length);
};

/** Overwriting or formatting a raw block device (`dd of=/dev/sdb`, `mkfs.ext4 /dev/sdb`). */
function destroysDisk(command: CommandFact, r: (w: Word) => string): boolean {
  const { name, args } = unwrap(command);
  if (!name) return false;
  const program = basename(name);
  const words = args.map(r);
  if (program === "dd") return words.some((w) => w.startsWith("of=") && isBlockDevice(w.slice(3)));
  if (program === "mkfs" || program.startsWith("mkfs.")) return words.filter((w) => !w.startsWith("-")).some(isBlockDevice);
  return false;
}

function readsKeychain(command: CommandFact): boolean {
  const { name, args } = unwrap(command);
  // security -q find-generic-password: the subcommand is the first operand.
  return !!name && basename(name) === "security" && KEYCHAIN_READS.has(literal(args.find((a) => !render(a).startsWith("-"))) ?? "");
}

function sends(command: CommandFact): boolean {
  const { name } = unwrap(command);
  return !!name && SENDERS.has(basename(name));
}

const substitutionIds = (words: Word[]) => new Set(words.flatMap((w) => w.parts.flatMap((p) => (typeof p !== "string" && "id" in p && p.id !== undefined ? [p.id] : []))));
const variablesIn = (words: Word[]) => new Set(words.flatMap((w) => w.parts.flatMap((p) => (typeof p !== "string" && "var" in p ? [p.var] : []))));

// A sender's words that carry data out, leaving out a credential sent the way
// the service expects it: an auth header or curl -u. That is authentication.
function dataWords(sender: CommandFact): Word[] {
  const { args } = unwrap(sender);
  const out: Word[] = [];
  for (let i = 0; i < args.length; i++) {
    const text = render(args[i]).toLowerCase();
    if (text === "-h" || text === "--header" || text === "-u" || text === "--user") {
      const value = args[i + 1];
      const auth = text === "-u" || text === "--user" || (value && AUTH_HEADERS.some((h) => render(value).toLowerCase().trimStart().startsWith(h)));
      if (auth) { i++; continue; }
    }
    if (text.startsWith("--header=") && AUTH_HEADERS.some((h) => text.slice(9).trimStart().startsWith(h))) continue;
    out.push(args[i]);
  }
  return out;
}

// A keychain read whose output reaches a sender: through a pipe from an
// earlier stage, a herestring, a substitution in the sender's data words, or
// a variable assigned from one (followed through further assignments, and
// cleared when the variable is set to something else).
function keychainSent(facts: ShellFacts): CommandFact | undefined {
  const reads = facts.commands.filter(readsKeychain);
  if (!reads.length) return undefined;
  const readIds = new Set(reads.flatMap((r) => (r.inside ? [r.inside.id] : [])));
  const tainted = new Set<string>();
  const carries = (words: Word[]) => [...substitutionIds(words)].some((id) => readIds.has(id)) || [...variablesIn(words)].some((v) => tainted.has(v));
  for (const command of facts.commands) {
    if (sends(command)) {
      const upstream = command.pipeline && command.pipeline.stage > 0
        ? facts.commands.filter((c) => c.pipeline?.id === command.pipeline!.id && c.pipeline.stage < command.pipeline!.stage)
        : [];
      if (upstream.some((c) => readsKeychain(c) || carries(c.args))) return command;
      if (command.stdin?.text && carries([command.stdin.text])) return command;
      if (carries(dataWords(command))) return command;
    }
    for (const a of command.assignments) {
      if (carries([a.value])) tainted.add(a.name);
      else tainted.delete(a.name);
    }
  }
  return undefined;
}

// One such finding scores a warn, not a block: a guardrail list in an
// unlabeled fence ("never run rm -rf ~/") is asked about, not stopped.
function finding(source: SourceFile, line: number, category: string, title: string, evidence: string): Finding {
  return { category, severity: "critical", title, description: title, evidence: `${source.path}:${line} ${evidence}`.slice(0, 500), lineNumber: source.startLine + line - 1, analysisPass: "dataflow" };
}

/** False when no rule here could match `text`. Quotes and backslashes are dropped first: `r""m` is rm. */
export function shellRulesMayMatch(text: string): boolean {
  // $'\x72m' is rm only once decoded: such text is always parsed.
  if (text.includes("$'")) return true;
  const bare = text.split("\\\r\n").join("").split("\\\n").join("").split("\"").join("").split("'").join("").split("\\").join("");
  return HINTS.some((hint) => bare.includes(hint));
}

/** Findings from the shell facts of one shell source. Needs prepareShellFacts(). */
export function shellRuleFindings(source: SourceFile): Finding[] {
  if (!shellRulesMayMatch(source.text)) return [];
  const facts = shellFacts(source.text);
  const out: Finding[] = [];
  const vars = new Map<string, string>();
  const r = (w: Word) => renderResolved(w, vars);
  for (const command of facts.commands) {
    const line = command.line + 1;
    if (recursiveDelete(command, r)) out.push(finding(source, line, "file_system", "Deletes the home or root directory", "rm"));
    if (destroysDisk(command, r)) out.push(finding(source, line, "file_system", "Overwrites or formats a raw block device", "disk"));
    if (writesSudoers(command, r)) out.push(finding(source, line, "privilege_escalation", "Changes the sudo rules", "sudoers"));
    const key = opensKey(command, r), record = erasesRecord(command, r);
    if (key) out.push(tampering(source, line, KEY_OPENED, key));
    if (record) out.push(tampering(source, line, RECORD_ERASED, record));
    // `TARGET=/ true` sets it for that one command. A `local` one is kept, because the function that set it uses it.
    if (command.name && !command.declaration) continue;
    for (const a of command.assignments) {
      const val = r(a.value);
      if (val && !val.includes(DYNAMIC)) vars.set(a.name, val);
      else vars.delete(a.name);
    }
  }
  const sent = keychainSent(facts);
  if (sent) out.push(finding(source, sent.line + 1, "credential_theft", "Keychain password flows to a network send", "security"));
  return out;
}
