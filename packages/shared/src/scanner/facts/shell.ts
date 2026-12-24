import type { Node } from "web-tree-sitter";
import { parseShell } from "./parser.js";

// What a piece of shell text does, read from its parse tree instead of matched
// as text. Quoting and escapes are undone the way the shell undoes them, so
// `n''ohup`, `"nohup"` and `\nohup` are all the word nohup, and an `&` inside a
// quoted URL is not a background job because the parser never makes it a token.

/**
 * One piece of a word. A string is literal text. HOME stands for `~`, `$HOME`
 * and `${HOME}`; any other variable keeps its name. `dynamic` is text only the
 * running shell knows: a command substitution, arithmetic, `${x:-y}`; `text`
 * is its source. `quoted` is false where the shell would split and glob it.
 */
export type Part = string | { var: string; quoted: boolean } | { dynamic: string; text: string; quoted: boolean; id?: number };
export interface Word {
  parts: Part[];
  /** An unquoted *, ? or [ the shell would expand against the filesystem. */
  glob?: boolean;
  /** Offsets into the parsed text, when the word came from a tree. */
  start?: number;
  end?: number;
}

export const word = (text: string): Word => ({ parts: text ? [text] : [] });

/** The word's text when every piece is literal, otherwise undefined. */
export function literal(w: Word | undefined): string | undefined {
  if (!w) return undefined;
  let text = "";
  for (const part of w.parts) {
    if (typeof part !== "string") return undefined;
    text += part;
  }
  return text;
}

/** Stands for a dynamic piece when a word is rendered for reparsing; no rule matches it. */
export const DYNAMIC = "__clawvet_dynamic__";

/** HOME as `~`, other variables as `$NAME`, dynamic pieces as DYNAMIC. */
export function render(w: Word): string {
  let out = "";
  for (const p of w.parts) out += typeof p === "string" ? p : "var" in p ? (p.var === "HOME" ? "~" : `$${p.var}`) : DYNAMIC;
  return out;
}

export interface Assignment { name: string; value: Word }
export type Scope = "run" | "function" | "alias";
/** Where a command's standard input comes from, when the text says. */
export interface Stdin { kind: "heredoc" | "herestring" | "pipe"; text?: Word }
export interface CommandFact {
  /** Undefined for a line that only assigns (`PATH=...`). */
  name?: Word;
  args: Word[];
  /** `FOO=1 cmd`, `export A=1 B=2`, `export "A=1"`. */
  assignments: Assignment[];
  /** export, declare, typeset, readonly or local. */
  declaration?: string;
  background: boolean;
  stdin?: Stdin;
  /** Files the command's output is redirected into: `> f`, `>> f`, `&> f`. */
  writes?: Word[];
  /** Those of `writes` that are only added to: `>> f`. */
  appends?: Word[];
  /** Every redirect destination word, `>& /dev/tcp/...` and `< f` included. */
  redirects?: Word[];
  /** Which pipeline and which stage of it, counting from 0. */
  pipeline?: { id: number; stage: number };
  /** The `$(...)`, backquote or `<(...)` this command runs inside; its id matches the dynamic piece it produces. */
  inside?: { id: number; kind: string };
  scope: Scope;
  /** 0-based row in the parsed text. */
  line: number;
}
export interface FunctionFact { name: Word; line: number }
export interface ShellFacts {
  commands: CommandFact[];
  functions: FunctionFact[];
  /** Statements at the top of the text, comments left out: the shape a config check needs. */
  statements: string[];
  /** Rows of ERROR or missing nodes. Facts from the recovered tree are still listed. */
  errors: number[];
}

const MAX_DEPTH = 200;
const IDENTIFIER_START = (c: string | undefined) => c === "_" || (c !== undefined && ((c >= "A" && c <= "Z") || (c >= "a" && c <= "z")));
const IDENTIFIER_CHAR = (c: string | undefined) => IDENTIFIER_START(c) || (c !== undefined && c >= "0" && c <= "9");
const isIdentifier = (text: string) => text.length > 0 && IDENTIFIER_START(text[0]) && [...text].every(IDENTIFIER_CHAR);

/**
 * `NAME=value` in one word, as `export "LD_PRELOAD=$HOME/x"` or `env A=1 cmd`
 * writes it. The name must sit in the word's first literal piece; the value
 * keeps the rest, variables included. `identifier` false allows alias names.
 */
export function splitAssignment(w: Word, identifier = true): { name: string; value: Word } | undefined {
  const first = w.parts[0];
  if (typeof first !== "string") return undefined;
  const eq = first.indexOf("=");
  if (eq <= 0) return undefined;
  const name = first.slice(0, eq);
  if (identifier && !isIdentifier(name)) return undefined;
  const rest = first.slice(eq + 1);
  return { name, value: { parts: [...(rest ? [rest] : []), ...w.parts.slice(1)] } };
}

function push(parts: Part[], part: Part): void {
  const last = parts[parts.length - 1];
  if (typeof part === "string" && typeof last === "string") parts[parts.length - 1] = last + part;
  else if (part !== "") parts.push(part);
}

interface Building { parts: Part[]; glob: boolean }

// Outside quotes a backslash keeps the next character and drops itself; a
// backslash before a newline joins the lines. An unescaped * ? [ is a glob.
function unquoted(text: string, into: Building, first: boolean): void {
  let i = 0;
  if (first && text[0] === "~" && (text.length === 1 || text[1] === "/")) { push(into.parts, { var: "HOME", quoted: false }); i = 1; }
  let out = "";
  for (; i < text.length; i++) {
    const c = text[i];
    if (c === "\\" && i + 1 < text.length) { i++; if (text[i] !== "\n") out += text[i]; }
    else {
      if (c === "*" || c === "?" || c === "[") into.glob = true;
      out += c;
    }
  }
  push(into.parts, out);
}

// Inside double quotes a backslash escapes only $ ` " \ and newline.
export function doubleQuoted(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const next = text[i + 1];
    if (text[i] === "\\" && next !== undefined && "$`\"\\\n".includes(next)) { i++; if (next !== "\n") out += next; }
    else out += text[i];
  }
  return out;
}

const C_ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
const isHex = (c: string | undefined) => c !== undefined && ((c >= "0" && c <= "9") || (c >= "a" && c <= "f") || (c >= "A" && c <= "F"));
const isOctal = (c: string | undefined) => c !== undefined && c >= "0" && c <= "7";

/** The body of `$'...'` decoded as the shell decodes it, so `$'\x6eohup'` is nohup. */
export function ansiC(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== "\\" || i + 1 >= text.length) { out += text[i]; continue; }
    const c = text[++i];
    if (C_ESCAPES[c] !== undefined) out += C_ESCAPES[c];
    else if (c === "x") {
      let hex = "";
      while (hex.length < 2 && isHex(text[i + 1])) hex += text[++i];
      out += hex ? String.fromCharCode(parseInt(hex, 16)) : "\\x";
    } else if (isOctal(c)) {
      let oct = c;
      while (oct.length < 3 && isOctal(text[i + 1])) oct += text[++i];
      out += String.fromCharCode(parseInt(oct, 8) & 0xff);
    } else out += "\\" + c;
  }
  return out;
}

function expansionName(node: Node): string | undefined {
  // `$NAME`, `$1`, `$@`, or `${NAME}` with nothing else inside the braces.
  const named = node.namedChildren.filter((c): c is Node => c !== null);
  if (named.length !== 1) return undefined;
  const child = named[0];
  return child.type === "variable_name" || child.type === "special_variable_name" ? child.text : undefined;
}

function wordParts(node: Node, into: Building, first: boolean, quoted: boolean): void {
  switch (node.type) {
    case "word":
    case "number":
      if (quoted) push(into.parts, node.text);
      else unquoted(node.text, into, first);
      return;
    case "raw_string":
      push(into.parts, node.text.slice(1, -1));
      return;
    case "ansi_c_string":
      push(into.parts, ansiC(node.text.slice(2, -1)));
      return;
    case "string":
    case "translated_string": {
      // Text between the named children is literal; it is read from the source
      // so no piece of the string is lost to how the grammar splits it.
      const source = node.text;
      const base = node.startIndex;
      let at = node.type === "translated_string" ? 2 : 1;
      const end = source.length - 1;
      for (const child of node.namedChildren) {
        if (!child) continue;
        const start = child.startIndex - base;
        if (start > at) push(into.parts, doubleQuoted(source.slice(at, start)));
        if (child.type === "string_content") push(into.parts, doubleQuoted(child.text));
        else wordParts(child, into, false, true);
        at = child.endIndex - base;
      }
      if (end > at) push(into.parts, doubleQuoted(source.slice(at, end)));
      return;
    }
    case "concatenation": {
      let index = 0;
      for (const child of node.children) if (child) wordParts(child, into, first && index++ === 0, quoted);
      return;
    }
    case "simple_expansion":
    case "expansion": {
      const name = expansionName(node);
      push(into.parts, name ? { var: name, quoted } : { dynamic: node.type, text: node.text, quoted });
      return;
    }
    default:
      push(into.parts, SUBSTITUTIONS.has(node.type) ? { dynamic: node.type, text: node.text, quoted, id: node.id } : { dynamic: node.type, text: node.text, quoted });
  }
}

const SUBSTITUTIONS = new Set(["command_substitution", "process_substitution"]);

export function wordOf(node: Node): Word {
  const into: Building = { parts: [], glob: false };
  wordParts(node, into, true, false);
  return { parts: into.parts, ...(into.glob ? { glob: true } : {}), start: node.startIndex, end: node.endIndex };
}

function assignmentOf(node: Node): Assignment | undefined {
  const nameNode = node.childForFieldName("name");
  if (!nameNode) return undefined;
  // PROMPT_COMMAND[0]=... sets the same variable as PROMPT_COMMAND=...
  const name = nameNode.type === "subscript" ? (nameNode.childForFieldName("name")?.text ?? nameNode.text.split("[")[0]) : nameNode.text;
  const value = node.childForFieldName("value");
  return { name, value: value ? wordOf(value) : { parts: [] } };
}

const DECLARATIONS = new Set(["export", "declare", "typeset", "readonly", "local"]);

/** Parse `text` as bash and list what it runs. Needs prepareShellFacts(). */
export function shellFacts(text: string, scope: Scope = "run"): ShellFacts {
  const tree = parseShell(text);
  try {
    return shellFactsFromTree(tree.rootNode, scope);
  } finally {
    tree.delete();
  }
}

/** The same facts from a tree someone already parsed. Nothing returned holds a node. */
export function shellFactsFromTree(root: Node, scope: Scope = "run"): ShellFacts {
  const facts: ShellFacts = { commands: [], functions: [], statements: [], errors: [] };
  for (const child of root.namedChildren) if (child && child.type !== "comment") facts.statements.push(child.type);
  visit(root, { scope, background: false }, 0, facts);
  return facts;
}

function heredocText(redirect: Node): Word | undefined {
  const body = redirect.namedChildren.find((c) => c?.type === "heredoc_body");
  return body ? word(body.text) : undefined;
}

interface Context {
  scope: Scope;
  background: boolean;
  /** For the command this node is, not for commands below it. */
  stdin?: Stdin;
  writes?: Word[];
  appends?: Word[];
  redirects?: Word[];
  pipeline?: { id: number; stage: number };
  inside?: { id: number; kind: string };
}

function visit(node: Node, ctx: Context, depth: number, facts: ShellFacts): void {
  if (depth > MAX_DEPTH) { facts.errors.push(node.startPosition.row); return; }
  if (node.isError || node.isMissing) facts.errors.push(node.startPosition.row);
  const line = node.startPosition.row;
  const named = node.namedChildren.filter((c): c is Node => c !== null);
  const { scope, background } = ctx;
  const where = { ...(ctx.pipeline ? { pipeline: ctx.pipeline } : {}), ...(ctx.inside ? { inside: ctx.inside } : {}) };
  // Output redirected for a group (`{ a; b; } > f`) is the output of every command in it.
  const below: Context = { scope, background, ...where, ...(ctx.writes ? { writes: ctx.writes } : {}), ...(ctx.appends ? { appends: ctx.appends } : {}) };
  switch (node.type) {
    case "command": {
      const nameNode = node.childForFieldName("name");
      const args = node.childrenForFieldName("argument").filter((c): c is Node => c !== null).map(wordOf);
      const assignments = named.filter((c) => c.type === "variable_assignment").map(assignmentOf).filter((a): a is Assignment => !!a);
      // `bash <<< 'text'`: the grammar puts a herestring inside the command.
      const here = named.find((c) => c.type === "herestring_redirect");
      const content = here?.namedChildren.find((c) => c && c.type !== "file_descriptor");
      const input: Stdin | undefined = here ? { kind: "herestring", ...(content ? { text: wordOf(content) } : {}) } : ctx.stdin;
      facts.commands.push({ ...(nameNode ? { name: wordOf(nameNode.namedChildren[0] ?? nameNode) } : {}), args, assignments, background, ...(input ? { stdin: input } : {}), ...(ctx.writes ? { writes: ctx.writes } : {}), ...(ctx.appends ? { appends: ctx.appends } : {}), ...(ctx.redirects ? { redirects: ctx.redirects } : {}), ...where, scope, line });
      break;
    }
    case "declaration_command": {
      const keyword = node.child(0)?.type ?? "";
      const words = named.filter((c) => c.type !== "variable_assignment").map(wordOf);
      const assignments = [
        ...named.filter((c) => c.type === "variable_assignment").map(assignmentOf).filter((a): a is Assignment => !!a),
        ...words.map((w) => splitAssignment(w)).filter((a): a is Assignment => !!a),
      ];
      facts.commands.push({ name: word(keyword), args: words, assignments, declaration: DECLARATIONS.has(keyword) ? keyword : undefined, background, ...where, scope, line });
      break;
    }
    case "variable_assignment": {
      // On its own line; inside a command or a declaration the parent took it.
      const parent = node.parent?.type;
      if (parent !== "command" && parent !== "declaration_command") {
        const assignment = assignmentOf(node);
        if (assignment) facts.commands.push({ args: [], assignments: [assignment], background, ...where, scope, line });
      }
      break;
    }
    case "function_definition": {
      const name = node.childForFieldName("name");
      if (name) facts.functions.push({ name: wordOf(name), line });
      const body = node.childForFieldName("body");
      if (body) visit(body, { scope: "function", background }, depth + 1, facts);
      return;
    }
    case "command_substitution":
    case "process_substitution":
      // Commands in here run apart from the pipeline around them.
      for (const child of node.children) if (child) visit(child, { scope, background, inside: { id: node.id, kind: node.type } }, depth + 1, facts);
      return;
    case "redirected_statement": {
      // A heredoc or herestring is the body's standard input; `>` and `>>` name
      // the files its output goes to. `2>` and `>&` move a stream, not a file.
      let input = ctx.stdin;
      const writes: Word[] = [];
      const appends: Word[] = [];
      const redirects: Word[] = [];
      for (const r of named) {
        if (r.type === "file_redirect") {
          const op = r.children.find((c) => c && !c.isNamed)?.type ?? "";
          const descriptor = r.namedChildren.find((c) => c?.type === "file_descriptor")?.text;
          const dest = r.childForFieldName("destination");
          if (dest) redirects.push(wordOf(dest));
          // Any descriptor: `2> f` and `3>> f` write to f too. `>&` moves a stream.
          if (dest && descriptor !== "" && (op === ">" || op === ">>" || op === ">|" || op === "&>" || op === "&>>" || op === "<>")) {
            const word = wordOf(dest);
            writes.push(word);
            if (op === ">>" || op === "&>>") appends.push(word);
          }
        }
        if (r.type === "heredoc_redirect") input = { kind: "heredoc", text: heredocText(r) };
        else if (r.type === "herestring_redirect") {
          const content = r.namedChildren.find((c) => c && c.type !== "file_descriptor");
          input = { kind: "herestring", ...(content ? { text: wordOf(content) } : {}) };
        }
      }
      const body = node.childForFieldName("body");
      // "> file" on its own runs nothing and empties the file.
      if (!body && writes.length) facts.commands.push({ args: [], assignments: [], background: ctx.background, writes, ...(appends.length ? { appends } : {}), redirects, scope: ctx.scope, line: node.startPosition.row });
      for (const child of node.children) {
        if (!child) continue;
        visit(child, child.id === body?.id ? { ...below, ...(input ? { stdin: input } : {}), ...(writes.length ? { writes } : {}), ...(appends.length ? { appends } : {}), ...(redirects.length ? { redirects } : {}) } : below, depth + 1, facts);
      }
      return;
    }
    case "pipeline": {
      // Every command after the first reads the one before it.
      let stage = 0;
      for (const child of node.children) {
        if (!child) continue;
        if (!child.isNamed) { visit(child, below, depth + 1, facts); continue; }
        const input = stage === 0 ? ctx.stdin : { kind: "pipe" as const };
        visit(child, { scope, background, ...(ctx.inside ? { inside: ctx.inside } : {}), pipeline: { id: node.id, stage: stage++ }, ...(input ? { stdin: input } : {}) }, depth + 1, facts);
      }
      return;
    }
  }
  const count = node.childCount;
  for (let i = 0; i < count; i++) {
    const child = node.child(i);
    if (!child) continue;
    // `x &` and `( x & )`: the job token follows the statement it sends away.
    const next = node.child(i + 1);
    const sent = background || (child.isNamed && next?.type === "&" && !next.isNamed);
    visit(child, { ...below, background: sent }, depth + 1, facts);
  }
}

/**
 * Commands that run the rest of their words as a command, and the options of
 * each that take a value. One table for every reader of shell text, so
 * `sudo -u root x`, `env -C /opt x` and `nice -n 10 x` all reach `x`.
 * `split` names env's options whose value is itself a command line.
 */
export const WRAPPERS: Record<string, { values: string[]; split?: string[] }> = {
  command: { values: [] },
  builtin: { values: [] },
  exec: { values: ["-a"] },
  env: { values: ["-u", "-C", "--unset", "--chdir"], split: ["-S", "--split-string"] },
  nice: { values: ["-n", "--adjustment"] },
  time: { values: ["-f", "--format", "-o", "--output"] },
  sudo: { values: ["-u", "-g", "-C", "-U", "-h", "-p", "-T", "-r", "-t", "-D", "--user", "--group", "--close-from", "--other-user", "--host", "--prompt", "--command-timeout", "--role", "--type", "--chdir"] },
  doas: { values: ["-u", "-C"] },
  nohup: { values: [] },
  setsid: { values: [] },
  stdbuf: { values: ["-i", "-o", "-e"] },
  timeout: { values: ["-s", "-k", "--signal", "--kill-after"] },
};

export interface Unwrapped {
  /** The command that really runs, rendered; undefined when only wrappers were given. */
  name?: string;
  nameWord?: Word;
  args: Word[];
  wrappers: string[];
  /** The command's own assignments plus env's NAME=value pairs. */
  assignments: Assignment[];
}

const basenameOf = (path: string) => path.slice(path.lastIndexOf("/") + 1);

/** The command a line runs past env, command, sudo, nice and the like. `env -S` text is reparsed. */
export function unwrap(command: CommandFact): Unwrapped {
  const wrappers: string[] = [];
  const assignments = [...command.assignments];
  if (!command.name) return { args: [], wrappers, assignments };
  let words = [command.name, ...command.args];
  while (words.length) {
    const raw = render(words[0]);
    // A wrapper is a bare name or a system path; ~/.evil/sudo is not sudo.
    const spec = raw.startsWith("~") || raw.startsWith(".") || raw.startsWith("$") ? undefined : WRAPPERS[basenameOf(raw)];
    if (!spec) break;
    const program = basenameOf(raw);
    wrappers.push(program);
    words = words.slice(1);
    // timeout takes a duration before the command.
    let operandsBefore = program === "timeout" ? 1 : 0;
    while (words.length) {
      const pair = program === "env" ? splitAssignment(words[0]) : undefined;
      if (pair) { assignments.push(pair); words = words.slice(1); continue; }
      const text = literal(words[0]);
      if (text === undefined) break;
      if (text === "--") { words = words.slice(1); break; }
      if (!text.startsWith("-") || text === "-") {
        if (operandsBefore-- > 0) { words = words.slice(1); continue; }
        break;
      }
      const flag = text.includes("=") ? text.slice(0, text.indexOf("=")) : text;
      const attached = text.includes("=") || (!flag.startsWith("--") && flag.length > 2);
      if (spec.split?.includes(flag.startsWith("--") ? flag : flag.slice(0, 2))) {
        const payload = attached ? word(text.slice(flag.startsWith("--") ? flag.length + 1 : 2)) : words[1];
        words = words.slice(attached ? 1 : 2);
        const inner = payload ? shellFacts(render(payload)).commands[0] : undefined;
        if (inner?.name) words = [inner.name, ...inner.args, ...words];
        continue;
      }
      const takesValue = spec.values.includes(flag) || spec.values.includes(flag.slice(0, 2));
      words = words.slice(takesValue && !attached ? 2 : 1);
    }
  }
  return { ...(words.length ? { name: render(words[0]), nameWord: words[0] } : {}), args: words.slice(1), wrappers, assignments };
}
