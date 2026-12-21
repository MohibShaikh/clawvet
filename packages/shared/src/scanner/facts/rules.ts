import type { Finding, SourceFile } from "../../types.js";
import { literal, render, shellFacts, unwrap, type CommandFact, type ShellFacts, type Word } from "./shell.js";

// Rules read from the shell facts of a script or a shell fence, for attacks
// the dataflow engine has no source or sink for. Each needs the command shape,
// not a word in the text: `rm -rf ~/` deletes home, `rm -rf ~/.cache/x` does
// not; a keychain password read is how some tools load an API key, and only
// becomes theft when it flows into a network send.

const basename = (path: string) => path.slice(path.lastIndexOf("/") + 1);
// Text that may hold one of these shapes; anything else is not parsed.
const HINTS = ["rm", "sudoers", "find-generic-password", "find-internet-password", "dump-keychain"];

const HOME_OR_ROOT = new Set(["~", "~/", "~/*", "~/.*", "/", "/*", "/.*", "$HOME", "$HOME/", "$HOME/*"]);
const SENDERS = new Set(["curl", "wget", "nc", "ncat", "netcat", "socat", "http", "https", "httpie", "telnet"]);
const KEYCHAIN_READS = new Set(["find-generic-password", "find-internet-password", "dump-keychain"]);

function recursiveDelete(command: CommandFact): boolean {
  const { name, args } = unwrap(command);
  if (!name || basename(name) !== "rm") return false;
  let recursive = false;
  const targets: string[] = [];
  let options = true;
  for (const arg of args) {
    const text = render(arg);
    if (options && text === "--") { options = false; continue; }
    if (options && text.startsWith("--")) { if (text === "--recursive") recursive = true; continue; }
    if (options && text.startsWith("-") && text.length > 1) { if (text.includes("r") || text.includes("R")) recursive = true; continue; }
    targets.push(text);
  }
  return recursive && targets.some((t) => HOME_OR_ROOT.has(t.endsWith("//") ? t.slice(0, -1) : t));
}

const isSudoers = (path: string) => path === "/etc/sudoers" || path.startsWith("/etc/sudoers.d/");

function writesSudoers(command: CommandFact): boolean {
  if (command.writes?.some((w) => isSudoers(render(w)))) return true;
  const { name, args } = unwrap(command);
  if (!name) return false;
  const program = basename(name);
  const operands = args.map(render).filter((a) => !a.startsWith("-"));
  // tee [-a] FILE, and the last operand of cp, mv, install, ln.
  if (program === "tee") return operands.some(isSudoers);
  if (program === "cp" || program === "mv" || program === "install" || program === "ln") return operands.length > 1 && isSudoers(operands[operands.length - 1]);
  return false;
}

function readsKeychain(command: CommandFact): boolean {
  const { name, args } = unwrap(command);
  return !!name && basename(name) === "security" && KEYCHAIN_READS.has(literal(args[0]) ?? "");
}

function sends(command: CommandFact): boolean {
  const { name } = unwrap(command);
  return !!name && SENDERS.has(basename(name));
}

const substitutionIds = (words: Word[]) => new Set(words.flatMap((w) => w.parts.flatMap((p) => (typeof p !== "string" && "id" in p && p.id !== undefined ? [p.id] : []))));
const variablesIn = (words: Word[]) => new Set(words.flatMap((w) => w.parts.flatMap((p) => (typeof p !== "string" && "var" in p ? [p.var] : []))));

// A keychain read whose output reaches a sender: a later stage of the same
// pipeline, a substitution in the sender's words, or a variable assigned from
// one and used by the sender.
function keychainSent(facts: ShellFacts): CommandFact | undefined {
  const reads = facts.commands.filter(readsKeychain);
  if (!reads.length) return undefined;
  const senders = facts.commands.filter(sends);
  const tainted = new Set<string>();
  for (const command of facts.commands) {
    for (const a of command.assignments) {
      const ids = substitutionIds([a.value]);
      if (reads.some((r) => r.inside && ids.has(r.inside.id))) tainted.add(a.name);
    }
  }
  return senders.find((sender) => {
    if (sender.pipeline && reads.some((r) => r.pipeline?.id === sender.pipeline!.id && r.pipeline.stage < sender.pipeline!.stage)) return true;
    const ids = substitutionIds(sender.args);
    if (reads.some((r) => r.inside && ids.has(r.inside.id))) return true;
    return [...variablesIn(sender.args)].some((v) => tainted.has(v));
  });
}

function finding(source: SourceFile, line: number, category: string, title: string, evidence: string): Finding {
  return { category, severity: "critical", title, description: title, evidence: `${source.path}:${line} ${evidence}`.slice(0, 500), lineNumber: source.startLine + line - 1, analysisPass: "dataflow" };
}

/** False when no rule here could match `text`. Quotes and backslashes are dropped first: `r""m` is rm. */
export function shellRulesMayMatch(text: string): boolean {
  const bare = text.split("\\\n").join("").split("\"").join("").split("'").join("").split("\\").join("");
  return HINTS.some((hint) => bare.includes(hint));
}

/** Findings from the shell facts of one shell source. Needs prepareShellFacts(). */
export function shellRuleFindings(source: SourceFile): Finding[] {
  if (!shellRulesMayMatch(source.text)) return [];
  const facts = shellFacts(source.text);
  const out: Finding[] = [];
  for (const command of facts.commands) {
    const line = command.line + 1;
    if (recursiveDelete(command)) out.push(finding(source, line, "file_system", "Deletes the home or root directory", "rm"));
    if (writesSudoers(command)) out.push(finding(source, line, "privilege_escalation", "Changes the sudo rules", "sudoers"));
  }
  const sent = keychainSent(facts);
  if (sent) out.push(finding(source, sent.line + 1, "credential_theft", "Keychain password flows to a network send", "security"));
  return out;
}
