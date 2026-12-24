import type { Node, Parser, Tree } from "web-tree-sitter";
import { configGeneration, createParser } from "../dataflow/parser.js";

// What the process calls of a Python or JavaScript source start, read from the
// parse tree. Text matching could be shown a different call than the one that
// runs (a quote in a comment, an escaped option name, `["ffmpeg"] and cmd`).
// Here anything that is not one of the few plain shapes below is not vouched for.

export type CodeLanguage = "python" | "javascript" | "typescript" | "tsx";
/**
 * known:  one of PLAIN_PROGRAMS, named in the code, with a plain argument list
 *         and only options that change neither what runs nor how.
 * chosen: a program ClawVet cannot vouch for, or options it cannot see.
 * opaque: a shell, an interpreter, a command line, or a program name built here.
 */
export type ProcessKind = "known" | "chosen" | "opaque";
export interface CodeFacts {
  /** The process calls that start on a line (from 1): how many, and the worst kind among them. */
  calls: Map<number, { kind: ProcessKind; count: number }>;
  /** Every call to `compile` in this source reaches a function written out in it, and nothing else has that name. */
  definesCompile: boolean;
}

// Each only converts, renders or lists what it is given. A list of what is
// allowed, because a list of what is not is never complete: 61 launchers and
// copiers nobody had thought of went past one in review.
const PLAIN_PROGRAMS = new Set(["ffmpeg", "ffprobe", "pdftoppm", "pdftotext", "pdfinfo", "soffice", "libreoffice", "lsof", "which", "where"]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "rbash", "csh", "tcsh", "fish", "cmd", "powershell", "pwsh", "busybox", "osascript"]);
const RUNS_CODE = new Set([...SHELLS, "python", "pythonw", "pypy", "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
  "sudo", "su", "doas", "env", "xargs", "nohup", "setsid", "npx", "npm", "pnpm", "yarn", "uv", "uvx", "pip", "pipx", "base64", "chmod", "chown", "rm", "dd", "crontab", "launchctl", "systemctl"]);
const PYTHON_CALLS = new Set(["subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "Popen"]);
const PYTHON_LOADERS = new Set(["spec_from_file_location", "util.spec_from_file_location", "importlib.util.spec_from_file_location"]);
const JS_CALLS = new Set(["spawn", "execFile", "execFileSync"]);
const PYTHON_OPTIONS = new Set(["check", "capture_output", "text", "universal_newlines", "encoding", "errors", "timeout", "stdout", "stderr", "bufsize"]);
const JS_OPTIONS = new Set(["encoding", "stdio", "timeout", "maxBuffer", "windowsHide"]);

const ready = new Map<CodeLanguage, { parser: Parser; generation: number }>();
const LANGUAGES: CodeLanguage[] = ["python", "javascript", "typescript", "tsx"];

export async function prepareCodeFacts(): Promise<void> {
  const generation = configGeneration();
  for (const language of LANGUAGES) {
    if (ready.get(language)?.generation === generation) continue;
    const parser = await createParser(language);
    if (configGeneration() !== generation) { parser.delete(); return prepareCodeFacts(); }
    const old = ready.get(language);
    ready.set(language, { parser, generation });
    try { old?.parser.delete(); } catch { /* an old configuration's parser may already be gone */ }
  }
}
export const codeFactsReady = (): boolean => LANGUAGES.every((language) => ready.get(language)?.generation === configGeneration());

const kids = (node: Node | null | undefined): Node[] => (node?.namedChildren ?? []).filter((child): child is Node => !!child && child.type !== "comment");
/** The value of a string with nothing in it but plain characters. */
function plainString(node: Node | undefined): string | undefined {
  if (node?.type !== "string") return;
  const inner = kids(node);
  const parts = inner.filter((child) => child.type !== "string_start" && child.type !== "string_end");
  if (parts.some((child) => child.type !== "string_content" && child.type !== "string_fragment") || parts.some((child) => kids(child).length)) return;
  return parts.map((child) => child.text).join("");
}
function isName(node: Node | undefined): boolean {
  if (!node) return false;
  if (node.type === "identifier" || node.type === "this") return true;
  if (node.type === "attribute" || node.type === "member_expression" || node.type === "subscript" || node.type === "subscript_expression") return isName(kids(node)[0]);
  return false;
}
/** "/usr/bin/python3.12" and "CMD.EXE" as the names in the sets above. */
function programName(path: string): string {
  let name = path.slice(Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\")) + 1).toLowerCase();
  if (name.endsWith(".exe")) name = name.slice(0, -4);
  let end = name.length;
  while (end > 1 && (name[end - 1] === "." || (name[end - 1] >= "0" && name[end - 1] <= "9"))) end--;
  return name.slice(0, end);
}

interface Context { shell: boolean; path: boolean }

function judge(items: Node[], plainOptions: boolean, context: Context): ProcessKind {
  const unknown: ProcessKind = context.shell ? "opaque" : "chosen";
  const program = plainString(items[0]);
  if (program === undefined) {
    if (!isName(items[0])) return "opaque";
    // An interpreter by way of sys.executable or a variable, given a flag, is given code.
    return plainString(items[1])?.startsWith("-") ? "opaque" : unknown;
  }
  if (RUNS_CODE.has(programName(program))) return "opaque";
  // A path is a file, not a name; a space or a control character is a command line.
  for (const char of program) if (char === "/" || char === "\\" || char === "~" || char <= " " || ";|&<>$`".includes(char)) return "opaque";
  // Fetching or uploading is not what these programs are vouched for.
  const remote = items.slice(1).some((item) => item.text.includes("://"));
  return PLAIN_PROGRAMS.has(program) && plainOptions && !remote && !context.path && !context.shell ? "known" : unknown;
}

function pythonCall(call: Node, context: Context): ProcessKind {
  const args = kids(call.childForFieldName("arguments"));
  let plain = true;
  const positional: Node[] = [];
  for (const arg of args) {
    if (arg.type === "keyword_argument") {
      const name = arg.childForFieldName("name")?.text ?? "", value = arg.childForFieldName("value");
      if (name === "shell" && value?.type === "false") continue;
      if (name === "shell" || name === "executable") return "opaque";
      // The program can be passed by name, and an escaped or full-width name is still that name to Python.
      if (name === "args" || name.normalize("NFKC") !== name) return "opaque";
      plain &&= PYTHON_OPTIONS.has(name);
    } else if (arg.type === "dictionary_splat" || arg.type === "list_splat") {
      // A name may be ordinary options passed along. Anything written out here
      // had no reason to be unpacked.
      if (!isName(kids(arg)[0])) return "opaque";
      plain = false;
    }
    else positional.push(arg);
  }
  // Popen(args, bufsize, executable, ...): the program can be swapped by position.
  if (positional.length !== 1) return "opaque";
  let first = positional[0];
  if (first.type === "binary_operator") {
    const left = first.childForFieldName("left"), right = first.childForFieldName("right");
    if (first.childForFieldName("operator")?.text !== "+" || left?.type !== "list" || !isName(right ?? undefined)) return "opaque";
    first = left;
  }
  if (first.type === "list") return kids(first).length ? judge(kids(first), plain, context) : "opaque";
  // A bare name may hold a list or a whole command line.
  return isName(first) ? (context.shell ? "opaque" : "chosen") : "opaque";
}

function jsCall(call: Node, context: Context): ProcessKind {
  const args = kids(call.childForFieldName("arguments"));
  if (!args.length || args[0].type === "spread_element") return "opaque";
  let plain = true;
  const rest = args.slice(1), items = [args[0]];
  if (rest[0]?.type === "array") items.push(...kids(rest.shift()));
  // A name here may hold the arguments or the options, shell among them.
  else if (rest[0] && isName(rest[0])) { rest.shift(); plain = false; }
  for (const arg of rest) {
    if (arg.type === "arrow_function" || arg.type === "function_expression") continue;
    if (arg.type !== "object") { plain = false; continue; }
    for (const pair of kids(arg)) {
      const key = pair.type === "pair" ? pair.childForFieldName("key") : undefined;
      if (!key) { plain = false; continue; }
      const name = key.type === "string" ? plainString(key) : key.type === "property_identifier" && !key.text.includes("\\") ? key.text : undefined;
      if (name === undefined) return "opaque";
      if (name === "shell" && pair.childForFieldName("value")?.type === "false") continue;
      if (name === "shell") return "opaque";
      plain &&= JS_OPTIONS.has(name);
    }
  }
  return judge(items, plain, context);
}

// Where the name `compile` may appear without giving it another meaning.
const NAME_USES = new Set(["arguments", "export_specifier", "return_statement"]);
const FUNCTIONS = new Set(["function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration", "class_static_block"]);
/**
 * Whether each `compile(...)` reaches a function of that name written out here.
 * A decoy in some other scope, or a second meaning such as `compile = Function`,
 * makes the answer no for the whole source.
 */
function ownCompile(names: Node[]): boolean {
  const scopes = new Set<number>(), calls: Node[] = [];
  for (const name of names) {
    const parent = name.parent;
    if (!parent) return false;
    const is = (field: string) => parent.childForFieldName(field)?.id === name.id;
    const value = parent.type === "variable_declarator" ? parent.childForFieldName("value")?.type : undefined;
    // `function compile() {}` used as a value has that name only inside itself.
    if (is("name") && parent.type === "function_expression") scopes.add(parent.id);
    else if (is("name") && (parent.type === "function_declaration" || value === "arrow_function" || value === "function_expression")) {
      const statement = value ? parent.parent!.parent : parent.parent;
      let scope = statement?.type === "export_statement" ? statement.parent : statement;
      // A `var` belongs to the whole body of the function around it. Parameters
      // and computed method names are outside the body and do not see it.
      if (value && parent.parent!.type === "variable_declaration") while (scope?.parent && !FUNCTIONS.has(scope.parent.type)) scope = scope.parent;
      if (!scope) return false;
      scopes.add(scope.id);
    } else if (parent.type === "call_expression" && is("function")) calls.push(name);
    else if (!NAME_USES.has(parent.type)) return false;
  }
  return calls.every((call) => {
    for (let node: Node | null = call; node; node = node.parent) if (scopes.has(node.id)) return true;
    return false;
  });
}

const WORST: Record<ProcessKind, number> = { known: 0, chosen: 1, opaque: 2 };

/** Undefined when the parser is not prepared or the text does not parse: nothing in it is vouched for. */
export function codeFacts(text: string, language: CodeLanguage): CodeFacts | undefined {
  const entry = ready.get(language);
  if (!entry || entry.generation !== configGeneration()) return;
  let tree: Tree | null = null;
  try {
    tree = entry.parser.parse(text);
    if (!tree || tree.rootNode.hasError) return;
    const python = language === "python";
    const context: Context = { shell: false, path: false };
    const found: Node[] = [];
    const compileNames: Node[] = [];
    // Anything that could give the name `compile` a value out of sight: an escaped
    // spelling, a `with` block, or a property or string of that name.
    let otherCompile = false;
    const stack: Node[] = [tree.rootNode];
    while (stack.length) {
      const node = stack.pop()!;
      if (node.type === "string") {
        const value = plainString(node);
        if (value !== undefined) {
          context.shell ||= SHELLS.has(programName(value));
          context.path ||= value === "PATH";
          otherCompile ||= value === "compile";
        }
      } else if (node.type === "property_identifier") {
        context.path ||= node.text === "PATH";
        otherCompile ||= node.text === "compile" || node.text.includes("\\");
      } else if (node.type === "with_statement") otherCompile = true;
      else if (node.type === "identifier" || node.type === "shorthand_property_identifier_pattern") {
        if (node.text === "compile") compileNames.push(node);
        // `c\u006fmpile` is the same name to JavaScript.
        else otherCompile ||= node.text.includes("\\");
      } else if (node.type === (python ? "call" : "call_expression")) found.push(node);
      for (const child of kids(node)) stack.push(child);
    }
    const calls: CodeFacts["calls"] = new Map();
    const add = (node: Node, kind: ProcessKind) => {
      const line = (node.childForFieldName("function") ?? node).endPosition.row + 1, before = calls.get(line);
      calls.set(line, { kind: before && WORST[before.kind] > WORST[kind] ? before.kind : kind, count: (before?.count ?? 0) + 1 });
    };
    for (const call of found) {
      const callee = call.childForFieldName("function");
      if (!callee) continue;
      if (python) {
        if (PYTHON_CALLS.has(callee.text)) add(call, pythonCall(call, context));
        else if (PYTHON_LOADERS.has(callee.text)) add(call, context.shell ? "opaque" : "chosen");
      } else {
        const name = callee.type === "member_expression" ? callee.childForFieldName("property")?.text : callee.type === "identifier" ? callee.text : undefined;
        if (name && JS_CALLS.has(name)) add(call, jsCall(call, context));
      }
    }
    return { calls, definesCompile: !python && !otherCompile && compileNames.length > 0 && ownCompile(compileNames) };
  } finally { tree?.delete(); }
}
