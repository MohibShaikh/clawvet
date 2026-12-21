import type { Node } from "web-tree-sitter";
import { factsReady, parseWith, type FactsGrammar } from "./parser.js";
import { ansiC, type Part, type Word } from "./shell.js";

// Which processes a Python or JavaScript file starts, read from its parse tree.
//
// Each call to a process API (subprocess, os.system and os.exec*, asyncio's
// subprocess helpers, child_process) is listed with what it runs, as far as the
// text says: a program and its arguments, a command line a shell will read, or
// a file loaded as code. A value is read when it is a literal, literals joined
// with +, an f-string or template (its holes stay dynamic), or a name assigned
// once to one of those and never changed. Anything else is dynamic, and a
// caller treats a dynamic program as unknown.
//
// A process API used other than by calling it directly (`f = subprocess.run`)
// is listed as a reference: whatever later calls it is not visible here.

export type CodeLanguage = "python" | "javascript" | "typescript";
export interface ProcessCall {
  /** 1-based line in the parsed text. */
  line: number;
  api: string;
  kind: "argv" | "shell" | "module";
  /** Program and arguments; undefined when the list itself is not readable. */
  argv?: Word[];
  /** The command line a shell runs. */
  command?: Word;
  /** A file loaded as code. */
  path?: Word;
}
export interface CodeFacts {
  calls: ProcessCall[];
  /** 1-based lines where a process API is named but not called directly. */
  references: number[];
  /** 1-based lines of parse errors. */
  errors: number[];
}

const MAX_DEPTH = 300;
const dynamic = (node: Node): Word => ({ parts: [{ dynamic: node.type, text: node.text.slice(0, 200), quoted: true }] });
const concat = (words: Word[]): Word => {
  const parts: Part[] = [];
  for (const w of words) for (const p of w.parts) {
    const last = parts[parts.length - 1];
    if (typeof p === "string" && typeof last === "string") parts[parts.length - 1] = last + p;
    else parts.push(p);
  }
  return { parts };
};
const literalText = (w: Word | undefined) => (w && w.parts.every((p) => typeof p === "string") ? w.parts.join("") : undefined);

export function codeFacts(text: string, language: CodeLanguage): CodeFacts | undefined {
  const grammar: FactsGrammar = language;
  if (!factsReady(grammar)) return undefined;
  const tree = parseWith(grammar, text);
  try {
    return language === "python" ? pythonFacts(tree.rootNode) : javascriptFacts(tree.rootNode);
  } finally {
    tree.delete();
  }
}

function walk(root: Node, visit: (node: Node) => void): void {
  const stack: { node: Node; depth: number }[] = [{ node: root, depth: 0 }];
  while (stack.length) {
    const { node, depth } = stack.pop()!;
    visit(node);
    if (depth >= MAX_DEPTH) continue;
    for (let i = node.childCount - 1; i >= 0; i--) {
      const child = node.child(i);
      if (child) stack.push({ node: child, depth: depth + 1 });
    }
  }
}

function errorLines(root: Node): number[] {
  if (!root.hasError) return [];
  const rows = new Set<number>();
  walk(root, (n) => { if (n.isError || n.isMissing) rows.add(n.startPosition.row + 1); });
  return [...rows];
}

/** Names bound once to a value and never rebound or changed in place. */
function constants(root: Node, assignment: string, target: (node: Node) => { name: Node; value: Node | null } | undefined, mutated: (node: Node) => string | undefined): Map<string, Node> {
  const bound = new Map<string, Node | null>();
  const changed = new Set<string>();
  walk(root, (node) => {
    if (node.type === assignment) {
      const t = target(node);
      if (t) bound.set(t.name.text, bound.has(t.name.text) ? null : t.value);
    }
    const m = mutated(node);
    if (m) changed.add(m);
  });
  const out = new Map<string, Node>();
  for (const [name, value] of bound) if (value && !changed.has(name)) out.set(name, value);
  return out;
}

// ---------------------------------------------------------------- Python

const PY_ARGV = new Set(["run", "call", "check_call", "check_output", "Popen"]);
const PY_SHELL = new Set(["getoutput", "getstatusoutput"]);
const OS_SHELL = new Set(["system", "popen"]);
const OS_EXEC_V = new Set(["execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp"]);
const OS_EXEC_L = new Set(["execl", "execle", "execlp", "execlpe"]);
const OS_SPAWN_V = new Set(["spawnv", "spawnve", "spawnvp", "spawnvpe"]);
const OS_SPAWN_L = new Set(["spawnl", "spawnle", "spawnlp", "spawnlpe"]);
const ASYNCIO = new Set(["create_subprocess_exec", "create_subprocess_shell"]);
const UNBOUND_PROCESS = new Set(["spawn", "Popen", "execFile", "execFileSync", "spec_from_file_location"]);
const PY_MODULES: Record<string, Set<string>> = {
  subprocess: new Set([...PY_ARGV, ...PY_SHELL]),
  os: new Set([...OS_SHELL, ...OS_EXEC_V, ...OS_EXEC_L, ...OS_SPAWN_V, ...OS_SPAWN_L]),
  asyncio: ASYNCIO,
  "importlib.util": new Set(["spec_from_file_location"]),
};

function pythonString(node: Node): Word {
  const start = node.namedChildren.find((c) => c?.type === "string_start")?.text ?? "\"";
  // The prefix letters before the quote: r, b, f, u in any case and order.
  const raw = start.toLowerCase().includes("r");
  const parts: Word[] = [];
  for (const child of node.namedChildren) {
    if (!child) continue;
    if (child.type === "string_content") parts.push({ parts: [raw ? child.text : ansiC(child.text)] });
    else if (child.type === "interpolation") parts.push(dynamic(child));
  }
  return concat(parts);
}

function pythonValue(node: Node | null | undefined, consts: Map<string, Node>, depth = 0): Word | Word[] | undefined {
  if (!node || depth > 8) return undefined;
  switch (node.type) {
    case "string": return pythonString(node);
    case "concatenated_string": return concat(node.namedChildren.filter((c): c is Node => !!c).map(pythonString));
    case "list":
    case "tuple": {
      const items = node.namedChildren.filter((c): c is Node => !!c && c.type !== "comment");
      if (items.some((c) => c.type === "list_splat")) return undefined;
      return items.map((c) => { const v = pythonValue(c, consts, depth + 1); return v && !Array.isArray(v) ? v : dynamic(c); });
    }
    case "parenthesized_expression": return pythonValue(node.namedChildren[0], consts, depth + 1);
    case "identifier": {
      const bound = consts.get(node.text);
      return bound ? pythonValue(bound, consts, depth + 1) : undefined;
    }
    case "call": {
      // str(x) is x; os.path.join(<this file's folder>, "helper.py") is a sibling.
      const fn = node.childForFieldName("function")?.text ?? "";
      const args = (node.childForFieldName("arguments")?.namedChildren ?? []).filter((c): c is Node => !!c && c.type !== "comment");
      if (fn === "str" && args.length === 1) return pythonValue(args[0], consts, depth + 1);
      if ((fn === "os.path.join" || fn === "path.join") && args.length >= 2 && isScriptFolder(args[0])) {
        const rest = args.slice(1).map((a) => literalText(asWord(pythonValue(a, consts, depth + 1), a)));
        return rest.every((r) => r !== undefined) ? sibling(rest.join("/")) : undefined;
      }
      return undefined;
    }
    case "binary_operator": {
      // Path(__file__).parent / "helper.py"
      if (node.childForFieldName("operator")?.text === "/" && isScriptFolder(node.childForFieldName("left"))) {
        const right = node.childForFieldName("right");
        const rel = literalText(asWord(pythonValue(right, consts, depth + 1), right));
        return rel === undefined ? undefined : sibling(rel);
      }
      if (node.childForFieldName("operator")?.text !== "+") return undefined;
      const left = pythonValue(node.childForFieldName("left"), consts, depth + 1);
      const right = pythonValue(node.childForFieldName("right"), consts, depth + 1);
      if (Array.isArray(left) && Array.isArray(right)) return [...left, ...right];
      if (left && right && !Array.isArray(left) && !Array.isArray(right)) return concat([left, right]);
      return undefined;
    }
    default: return undefined;
  }
}

// The folder of the running script, written the usual ways.
const SCRIPT_FOLDERS = new Set([
  "os.path.dirname(__file__)", "path.dirname(__file__)",
  "os.path.dirname(os.path.abspath(__file__))", "os.path.dirname(os.path.realpath(__file__))",
  "Path(__file__).parent", "Path(__file__).resolve().parent", "Path(__file__).absolute().parent",
  "pathlib.Path(__file__).parent", "pathlib.Path(__file__).resolve().parent",
]);
const isScriptFolder = (node: Node | null | undefined) => !!node && SCRIPT_FOLDERS.has(node.text.split(" ").join("").split("\n").join(""));
// A path beside the script, relative to it; never one that climbs out.
const sibling = (rel: string): Word | undefined =>
  rel && !rel.startsWith("/") && !rel.split("/").includes("..") ? { parts: [rel] } : undefined;

const asWord = (v: Word | Word[] | undefined, node: Node | null | undefined): Word => (v && !Array.isArray(v) ? v : node ? dynamic(node) : { parts: [] });

function pythonFacts(root: Node): CodeFacts {
  // module alias -> module; bare name -> "module.function"
  const modules = new Map<string, string>();
  const names = new Map<string, string>();
  walk(root, (node) => {
    if (node.type === "import_statement") {
      for (const child of node.namedChildren) {
        if (!child) continue;
        const dotted = child.type === "aliased_import" ? child.childForFieldName("name") : child;
        const alias = child.type === "aliased_import" ? child.childForFieldName("alias")?.text : undefined;
        if (dotted && PY_MODULES[dotted.text]) modules.set(alias ?? dotted.text, dotted.text);
        // `import importlib.util` binds importlib; the call reads importlib.util.x.
        if (dotted?.text === "importlib.util" && !alias) modules.set("importlib.util", "importlib.util");
      }
    } else if (node.type === "import_from_statement") {
      const module = node.childForFieldName("module_name")?.text ?? "";
      const api = PY_MODULES[module];
      if (!api) return;
      for (const child of node.childrenForFieldName("name")) {
        if (!child) continue;
        const name = child.type === "aliased_import" ? child.childForFieldName("name")?.text : child.text;
        const alias = child.type === "aliased_import" ? child.childForFieldName("alias")?.text : name;
        if (name && alias && api.has(name)) names.set(alias, `${module}.${name}`);
      }
      // from os import * binds every one of them.
      if (node.namedChildren.some((c) => c?.type === "wildcard_import")) for (const name of api) names.set(name, `${module}.${name}`);
    }
  });
  const consts = constants(root, "assignment",
    (node) => { const left = node.childForFieldName("left"); return left?.type === "identifier" ? { name: left, value: node.childForFieldName("right") } : undefined; },
    (node) => {
      // x.append(...), x[0] = ..., x += ...: changed in place.
      if (node.type === "augmented_assignment") return node.childForFieldName("left")?.text;
      if (node.type === "attribute" && node.parent?.type === "call" && node.parent.childForFieldName("function")?.id === node.id) {
        const object = node.childForFieldName("object");
        if (object?.type === "identifier") return object.text;
      }
      if (node.type === "subscript" && node.parent?.type === "assignment" && node.parent.childForFieldName("left")?.id === node.id) return node.childForFieldName("value")?.text;
      return undefined;
    });
  // "subprocess.run" for a callee naming a process API, else undefined.
  const apiOf = (callee: Node | null): string | undefined => {
    if (!callee) return undefined;
    if (callee.type === "identifier") return names.get(callee.text);
    if (callee.type !== "attribute") return undefined;
    const object = callee.childForFieldName("object");
    const attribute = callee.childForFieldName("attribute")?.text ?? "";
    const module = object ? modules.get(object.text) : undefined;
    return module && PY_MODULES[module].has(attribute) ? `${module}.${attribute}` : undefined;
  };
  const facts: CodeFacts = { calls: [], references: [], errors: errorLines(root) };
  walk(root, (node) => {
    if (node.type === "call") {
      const callee = node.childForFieldName("function");
      const line = node.startPosition.row + 1;
      const api = apiOf(callee);
      if (!api) {
        // pexpect.spawn, pty.spawn, a Popen from elsewhere: a process API by
        // name, from a module this file does not show. Listed with nothing read.
        const last = callee?.type === "attribute" ? callee.childForFieldName("attribute")?.text : callee?.type === "identifier" ? callee.text : undefined;
        if (last && UNBOUND_PROCESS.has(last)) facts.calls.push({ line, api: callee!.text, kind: "argv" });
        return;
      }
      const args = node.childForFieldName("arguments");
      const positional = (args?.namedChildren ?? []).filter((c): c is Node => !!c && c.type !== "keyword_argument" && c.type !== "comment");
      const keyword = (name: string) => (args?.namedChildren ?? []).find((c) => c?.type === "keyword_argument" && c.childForFieldName("name")?.text === name)?.childForFieldName("value") ?? undefined;
      if (positional.some((c) => c.type === "list_splat" || c.type === "dictionary_splat") || (args?.namedChildren ?? []).some((c) => c?.type === "dictionary_splat")) {
        facts.calls.push({ line, api, kind: "argv" });
        return;
      }
      const fn = api.slice(api.lastIndexOf(".") + 1);
      const list = (node: Node | undefined) => { const v = pythonValue(node, consts); return Array.isArray(v) ? v : undefined; };
      if (api === "importlib.util.spec_from_file_location") {
        facts.calls.push({ line, api, kind: "module", path: asWord(pythonValue(positional[1] ?? keyword("location"), consts), positional[1]) });
      } else if ((PY_SHELL.has(fn) && api.startsWith("subprocess.")) || (OS_SHELL.has(fn) && api.startsWith("os.")) || fn === "create_subprocess_shell") {
        const arg = positional[0] ?? keyword("cmd");
        facts.calls.push({ line, api, kind: "shell", command: asWord(pythonValue(arg, consts), arg) });
      } else if (PY_ARGV.has(fn)) {
        const arg = positional[0] ?? keyword("args");
        const value = pythonValue(arg, consts);
        if (keyword("shell")?.type === "true" && value && !Array.isArray(value)) facts.calls.push({ line, api, kind: "shell", command: value });
        else if (keyword("shell") && keyword("shell")?.type !== "false") facts.calls.push({ line, api, kind: "argv" });
        else if (Array.isArray(value)) facts.calls.push({ line, api, kind: "argv", argv: value });
        else facts.calls.push({ line, api, kind: "argv", ...(value ? { argv: [value] } : {}) });
      } else if (fn === "create_subprocess_exec") {
        facts.calls.push({ line, api, kind: "argv", argv: positional.map((c) => asWord(pythonValue(c, consts), c)) });
      } else if (OS_EXEC_V.has(fn) || OS_SPAWN_V.has(fn)) {
        const at = OS_SPAWN_V.has(fn) ? 1 : 0;
        const rest = list(positional[at + 1]);
        facts.calls.push({ line, api, kind: "argv", ...(rest ? { argv: [asWord(pythonValue(positional[at], consts), positional[at]), ...rest.slice(1)] } : {}) });
      } else if (OS_EXEC_L.has(fn) || OS_SPAWN_L.has(fn)) {
        const at = OS_SPAWN_L.has(fn) ? 1 : 0;
        const end = fn.endsWith("e") ? -1 : undefined;
        const words = positional.slice(at).map((c) => asWord(pythonValue(c, consts), c));
        facts.calls.push({ line, api, kind: "argv", argv: [words[0], ...words.slice(2, end)].filter((w): w is Word => !!w) });
      }
      return;
    }
    // A process API named other than as the callee of a call.
    const named = node.type === "attribute" ? apiOf(node) : node.type === "identifier" && node.parent?.type !== "attribute" ? names.get(node.text) : undefined;
    if (!named) return;
    const parent = node.parent;
    if (parent?.type === "call" && parent.childForFieldName("function")?.id === node.id) return;
    if (parent && (parent.type.startsWith("import") || parent.type === "aliased_import" || parent.type === "dotted_name")) return;
    facts.references.push(node.startPosition.row + 1);
  });
  return facts;
}

// ------------------------------------------------------------ JavaScript

const JS_ARGV = new Set(["spawn", "spawnSync", "execFile", "execFileSync"]);
const JS_SHELL = new Set(["exec", "execSync"]);
const JS_MODULE = new Set(["fork"]);
const JS_API = new Set([...JS_ARGV, ...JS_SHELL, ...JS_MODULE]);
const CHILD_PROCESS = new Set(["child_process", "node:child_process"]);

function jsString(node: Node): Word {
  const parts: Word[] = [];
  for (const child of node.namedChildren) {
    if (!child) continue;
    if (child.type === "string_fragment") parts.push({ parts: [child.text] });
    else if (child.type === "escape_sequence") parts.push({ parts: [ansiC(child.text)] });
    else if (child.type === "template_substitution") parts.push(dynamic(child));
  }
  return concat(parts);
}

function jsValue(node: Node | null | undefined, consts: Map<string, Node>, depth = 0): Word | Word[] | undefined {
  if (!node || depth > 8) return undefined;
  switch (node.type) {
    case "string":
    case "template_string": return jsString(node);
    case "array": {
      const items = node.namedChildren.filter((c): c is Node => !!c && c.type !== "comment");
      if (items.some((c) => c.type === "spread_element")) return undefined;
      return items.map((c) => { const v = jsValue(c, consts, depth + 1); return v && !Array.isArray(v) ? v : dynamic(c); });
    }
    case "parenthesized_expression": return jsValue(node.namedChildren[0], consts, depth + 1);
    case "identifier": {
      const bound = consts.get(node.text);
      return bound ? jsValue(bound, consts, depth + 1) : undefined;
    }
    case "binary_expression": {
      if (node.childForFieldName("operator")?.text !== "+") return undefined;
      const left = jsValue(node.childForFieldName("left"), consts, depth + 1);
      const right = jsValue(node.childForFieldName("right"), consts, depth + 1);
      return left && right && !Array.isArray(left) && !Array.isArray(right) ? concat([left, right]) : undefined;
    }
    default: return undefined;
  }
}

const isChildProcessSource = (node: Node | null | undefined): boolean => {
  if (!node) return false;
  const literal = node.type === "string" ? literalText(jsString(node)) : undefined;
  if (literal !== undefined) return CHILD_PROCESS.has(literal);
  // require("child_process") or await import("child_process")
  if (node.type === "await_expression") return isChildProcessSource(node.namedChildren[0]);
  if (node.type === "call_expression") {
    const fn = node.childForFieldName("function");
    if (fn?.text === "require" || fn?.type === "import") return isChildProcessSource(node.childForFieldName("arguments")?.namedChildren[0]);
  }
  return false;
};

function javascriptFacts(root: Node): CodeFacts {
  const modules = new Set<string>();
  const names = new Map<string, string>();
  const bindPattern = (pattern: Node) => {
    if (pattern.type === "identifier") modules.add(pattern.text);
    else if (pattern.type === "object_pattern") {
      for (const prop of pattern.namedChildren) {
        if (!prop) continue;
        if (prop.type === "shorthand_property_identifier_pattern" && JS_API.has(prop.text)) names.set(prop.text, prop.text);
        if (prop.type === "pair_pattern") {
          const key = prop.childForFieldName("key")?.text;
          const value = prop.childForFieldName("value");
          if (key && JS_API.has(key) && value?.type === "identifier") names.set(value.text, key);
        }
      }
    }
  };
  walk(root, (node) => {
    if (node.type === "variable_declarator" && isChildProcessSource(node.childForFieldName("value"))) {
      const name = node.childForFieldName("name");
      if (name) bindPattern(name);
    } else if (node.type === "import_statement" && isChildProcessSource(node.childForFieldName("source"))) {
      walk(node, (n) => {
        if (n.type === "namespace_import" || (n.type === "identifier" && n.parent?.type === "import_clause")) {
          const id = n.type === "namespace_import" ? n.namedChildren.find((c) => c?.type === "identifier") : n;
          if (id) modules.add(id.text);
        } else if (n.type === "import_specifier") {
          const name = n.childForFieldName("name")?.text;
          const alias = n.childForFieldName("alias")?.text ?? name;
          if (name && alias && JS_API.has(name)) names.set(alias, name);
        }
      });
    }
  });
  const consts = constants(root, "variable_declarator",
    (node) => { const name = node.childForFieldName("name"); return name?.type === "identifier" ? { name, value: node.childForFieldName("value") } : undefined; },
    (node) => {
      if (node.type === "assignment_expression" || node.type === "augmented_assignment_expression") {
        const left = node.childForFieldName("left");
        return left?.type === "identifier" ? left.text : left?.type === "subscript_expression" || left?.type === "member_expression" ? left.childForFieldName("object")?.text : undefined;
      }
      if (node.type === "member_expression" && node.parent?.type === "call_expression" && node.parent.childForFieldName("function")?.id === node.id) {
        const object = node.childForFieldName("object");
        if (object?.type === "identifier") return object.text;
      }
      return undefined;
    });
  // The API a callee names. spawn and execFile are process APIs on any object,
  // as before; exec, execSync and fork only when bound to child_process.
  const apiOf = (callee: Node | null): string | undefined => {
    if (!callee) return undefined;
    if (callee.type === "identifier") return names.get(callee.text) ?? (JS_ARGV.has(callee.text) ? callee.text : undefined);
    if (callee.type !== "member_expression") return undefined;
    const property = callee.childForFieldName("property")?.text ?? "";
    if (!JS_API.has(property)) return undefined;
    const object = callee.childForFieldName("object");
    if (JS_ARGV.has(property)) return property;
    return object && (modules.has(object.text) || isChildProcessSource(object)) ? property : undefined;
  };
  const facts: CodeFacts = { calls: [], references: [], errors: errorLines(root) };
  walk(root, (node) => {
    if (node.type === "call_expression") {
      const api = apiOf(node.childForFieldName("function"));
      if (!api) return;
      const line = node.startPosition.row + 1;
      const positional = (node.childForFieldName("arguments")?.namedChildren ?? []).filter((c): c is Node => !!c && c.type !== "comment");
      if (positional.some((c) => c.type === "spread_element")) { facts.calls.push({ line, api: `child_process.${api}`, kind: "argv" }); return; }
      const first = positional[0];
      const value = jsValue(first, consts);
      const word = asWord(Array.isArray(value) ? undefined : value, first);
      if (JS_SHELL.has(api)) facts.calls.push({ line, api: `child_process.${api}`, kind: "shell", command: word });
      else if (JS_MODULE.has(api)) facts.calls.push({ line, api: `child_process.${api}`, kind: "module", path: word });
      else {
        // spawn(cmd, [args], { shell: true }) hands the joined line to a shell.
        const options = positional.find((c) => c.type === "object");
        const shell = options?.namedChildren.some((p) => p?.type === "pair" && p.childForFieldName("key")?.text === "shell" && p.childForFieldName("value")?.type !== "false");
        const second = positional[1]?.type === "object" ? undefined : positional[1];
        const rest = second ? jsValue(second, consts) : [];
        if (!Array.isArray(rest) || Array.isArray(value) || !value) facts.calls.push({ line, api: `child_process.${api}`, kind: "argv" });
        else if (shell) facts.calls.push({ line, api: `child_process.${api}`, kind: "shell", command: concat([word, ...rest.flatMap((r) => [{ parts: [" "] }, r])]) });
        else facts.calls.push({ line, api: `child_process.${api}`, kind: "argv", argv: [word, ...rest] });
      }
      return;
    }
    const named = node.type === "member_expression" ? apiOf(node) : node.type === "identifier" ? names.get(node.text) : undefined;
    if (!named) return;
    const parent = node.parent;
    if (parent?.type === "call_expression" && parent.childForFieldName("function")?.id === node.id) return;
    if (node.type === "identifier" && parent && (parent.type === "member_expression" || parent.type.includes("pattern") || parent.type.startsWith("import") || parent.type === "variable_declarator" && parent.childForFieldName("name")?.id === node.id)) return;
    facts.references.push(node.startPosition.row + 1);
  });
  return facts;
}
