import type { Node } from "web-tree-sitter";
import { parseShell } from "./parser.js";

// What a piece of shell text does, read from its parse tree instead of matched
// as text. Quoting and escapes are undone the way the shell undoes them, so
// `n''ohup`, `"nohup"` and `\nohup` are all the word nohup, and an `&` inside a
// quoted URL is not a background job because the parser never makes it a token.

/**
 * One piece of a word. A string is literal text. HOME stands for `~`, `$HOME`
 * and `${HOME}`; any other variable keeps its name. `dynamic` is text only the
 * running shell knows: a command substitution, arithmetic, `${x:-y}`.
 */
export type Part = string | { var: string } | { dynamic: string };
export interface Word { parts: Part[] }

/** The word's text when every piece is literal, otherwise undefined. */
export function literal(word: Word): string | undefined {
  let text = "";
  for (const part of word.parts) {
    if (typeof part !== "string") return undefined;
    text += part;
  }
  return text;
}

/** HOME as `~`, other variables as `$NAME`, dynamic pieces as NUL, which no path test matches. */
export function render(word: Word): string {
  return word.parts.map((p) => (typeof p === "string" ? p : "var" in p ? (p.var === "HOME" ? "~" : `$${p.var}`) : "\0")).join("");
}

export interface Assignment { name: string; value: Word }
export type Scope = "run" | "function" | "alias";
export interface CommandFact {
  /** Undefined for a line that only assigns (`PATH=...`). */
  name?: Word;
  args: Word[];
  /** `FOO=1 cmd`, `export A=1 B=2`, `export "A=1"`. */
  assignments: Assignment[];
  /** export, declare, typeset, readonly or local. */
  declaration?: string;
  background: boolean;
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
const IDENTIFIER_START = (c: string) => c === "_" || (c >= "A" && c <= "Z") || (c >= "a" && c <= "z");
const IDENTIFIER_CHAR = (c: string) => IDENTIFIER_START(c) || (c >= "0" && c <= "9");

/** `NAME=value` in a literal word, as `export "LD_PRELOAD=/x"` writes it. */
export function splitAssignment(text: string): { name: string; value: string } | undefined {
  const eq = text.indexOf("=");
  if (eq <= 0 || !IDENTIFIER_START(text[0])) return undefined;
  for (let i = 1; i < eq; i++) if (!IDENTIFIER_CHAR(text[i])) return undefined;
  return { name: text.slice(0, eq), value: text.slice(eq + 1) };
}

function push(parts: Part[], part: Part): void {
  const last = parts[parts.length - 1];
  if (typeof part === "string" && typeof last === "string") parts[parts.length - 1] = last + part;
  else if (part !== "") parts.push(part);
}

// Outside quotes a backslash keeps the next character and drops itself; a
// backslash before a newline joins the lines.
function unquoted(text: string, parts: Part[], first: boolean): void {
  let i = 0;
  if (first && text[0] === "~" && (text.length === 1 || text[1] === "/")) { push(parts, { var: "HOME" }); i = 1; }
  let out = "";
  for (; i < text.length; i++) {
    if (text[i] === "\\" && i + 1 < text.length) { i++; if (text[i] !== "\n") out += text[i]; }
    else out += text[i];
  }
  push(parts, out);
}

// Inside double quotes a backslash escapes only $ ` " \ and newline.
function doubleQuoted(text: string): string {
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

// $'...': the shell decodes C escapes, so `$'\x6eohup'` is nohup.
function ansiC(text: string): string {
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

function wordParts(node: Node, parts: Part[], first: boolean): void {
  switch (node.type) {
    case "word":
    case "number":
      unquoted(node.text, parts, first);
      return;
    case "raw_string":
      push(parts, node.text.slice(1, -1));
      return;
    case "ansi_c_string":
      push(parts, ansiC(node.text.slice(2, -1)));
      return;
    case "string":
    case "translated_string": {
      // Text between the named children is literal; it is read from the source
      // so no piece of the string is lost to how the grammar splits it.
      const source = node.text;
      const base = node.startIndex;
      let at = (node.type === "translated_string" ? 2 : 1);
      const end = source.length - 1;
      for (const child of node.namedChildren) {
        if (!child) continue;
        const start = child.startIndex - base;
        if (start > at) push(parts, doubleQuoted(source.slice(at, start)));
        if (child.type === "string_content") push(parts, doubleQuoted(child.text));
        else wordParts(child, parts, false);
        at = child.endIndex - base;
      }
      if (end > at) push(parts, doubleQuoted(source.slice(at, end)));
      return;
    }
    case "concatenation": {
      let index = 0;
      for (const child of node.children) if (child) wordParts(child, parts, first && index++ === 0);
      return;
    }
    case "simple_expansion":
    case "expansion": {
      const name = expansionName(node);
      push(parts, name ? { var: name } : { dynamic: node.type });
      return;
    }
    default:
      push(parts, { dynamic: node.type });
  }
}

export function wordOf(node: Node): Word {
  const parts: Part[] = [];
  wordParts(node, parts, true);
  return { parts };
}

function assignmentOf(node: Node): Assignment | undefined {
  const name = node.childForFieldName("name");
  if (!name) return undefined;
  const value = node.childForFieldName("value");
  return { name: name.text, value: value ? wordOf(value) : { parts: [] } };
}

function assignmentsIn(words: Word[]): Assignment[] {
  const out: Assignment[] = [];
  for (const word of words) {
    const text = literal(word);
    const split = text === undefined ? undefined : splitAssignment(text);
    if (split) out.push({ name: split.name, value: { parts: [split.value] } });
  }
  return out;
}

const DECLARATIONS = new Set(["export", "declare", "typeset", "readonly", "local"]);

/** Parse `text` as bash and list what it runs. Needs prepareShellFacts(). */
export function shellFacts(text: string, scope: Scope = "run"): ShellFacts {
  const tree = parseShell(text);
  try {
    const facts: ShellFacts = { commands: [], functions: [], statements: [], errors: [] };
    const root = tree.rootNode;
    for (const child of root.namedChildren) if (child && child.type !== "comment") facts.statements.push(child.type);
    visit(root, scope, false, 0, facts);
    return facts;
  } finally {
    tree.delete();
  }
}

function visit(node: Node, scope: Scope, background: boolean, depth: number, facts: ShellFacts): void {
  if (depth > MAX_DEPTH) { facts.errors.push(node.startPosition.row); return; }
  if (node.isError || node.isMissing) facts.errors.push(node.startPosition.row);
  const line = node.startPosition.row;
  switch (node.type) {
    case "command": {
      const nameNode = node.childForFieldName("name");
      const args = node.childrenForFieldName("argument").filter((c): c is Node => c !== null).map(wordOf);
      const assignments = node.namedChildren.filter((c): c is Node => c?.type === "variable_assignment").map(assignmentOf).filter((a): a is Assignment => !!a);
      facts.commands.push({ ...(nameNode ? { name: wordOf(nameNode.namedChildren[0] ?? nameNode) } : {}), args, assignments, background, scope, line });
      break;
    }
    case "declaration_command": {
      const keyword = node.child(0)?.type ?? "";
      const words = node.namedChildren.filter((c): c is Node => !!c && c.type !== "variable_assignment").map(wordOf);
      const assignments = [
        ...node.namedChildren.filter((c): c is Node => c?.type === "variable_assignment").map(assignmentOf).filter((a): a is Assignment => !!a),
        ...assignmentsIn(words),
      ];
      facts.commands.push({ name: { parts: [keyword] }, args: words, assignments, declaration: DECLARATIONS.has(keyword) ? keyword : undefined, background, scope, line });
      break;
    }
    case "variable_assignment": {
      // On its own line; inside a command or a declaration the parent took it.
      const parent = node.parent?.type;
      if (parent !== "command" && parent !== "declaration_command") {
        const assignment = assignmentOf(node);
        if (assignment) facts.commands.push({ args: [], assignments: [assignment], background, scope, line });
      }
      break;
    }
    case "function_definition": {
      const name = node.childForFieldName("name");
      if (name) facts.functions.push({ name: wordOf(name), line });
      const body = node.childForFieldName("body");
      if (body) visit(body, "function", background, depth + 1, facts);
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
    visit(child, scope, sent, depth + 1, facts);
  }
}
