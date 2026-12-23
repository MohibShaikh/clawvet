// A long `node -e "..."` program, read to its closing quote. The payload rule
// only looks at the first 4000 characters and calls anything longer hidden.
// This reads the rest, and says "plain" only when it finds no shell
// substitution, no escape that spells a name, and no word that starts a
// process, opens a connection, loads another module or evaluates text. When in
// doubt the answer is no and the finding stays. It is a word check: a name
// built up in a variable gets past it, as it does in a short program.

const MAX_PROGRAM = 128 * 1024;
const SAFE_MODULES = new Set(["fs", "path", "os", "util", "url", "assert", "readline", "querystring", "string_decoder"].flatMap((m) => [m, `node:${m}`]));
// Words that reach a process, a connection, a module or the evaluator. The
// global object and `this` (the global object in `node -e`) hold all of them.
const POWER = new Set([
  "eval", "Function", "constructor", "import", "module", "exports", "child_process", "globalThis", "this", "self", "Reflect", "Proxy",
  "fetch", "WebSocket", "EventSource", "XMLHttpRequest", "WebAssembly", "Worker", "atob", "Buffer", "fromCharCode", "fromCodePoint",
  "decodeURIComponent", "unescape", "base64", "hex", "spawn", "exec", "execSync", "spawnSync", "__proto__", "getBuiltinModule",
]);
const PROCESS_MEMBERS = new Set(["argv", "exit", "exitCode", "stdin", "stdout", "stderr"]);
// What may follow the closing quote. Anything else is more of the same word.
const WORD_END = new Set(["", " ", "\t", "\n", "\r", ";", "|", "&", ")", ">", "<"]);

const isWordChar = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "_" || c === "$" || c > "\x7f";
const isQuote = (c: string) => c === "'" || c === '"' || c === "`";

/** The program as Node receives it, or undefined when the shell or an unclosed quote decides part of it. */
function programText(content: string, open: number): string | undefined {
  const quote = content[open];
  const limit = Math.min(content.length, open + MAX_PROGRAM);
  let text = "";
  for (let i = open + 1; i < limit; i++) {
    const c = content[i];
    if (c === quote) return WORD_END.has(content[i + 1] ?? "") ? text : undefined;
    if (quote === '"') {
      if (c === "\\") {
        const next = content[++i];
        // A backslash before a newline joins the lines, which can split a word.
        if (next === undefined || next === "\n" || next === "\r") return undefined;
        text += next === '"' || next === "\\" || next === "`" || next === "$" ? next : `\\${next}`;
        continue;
      }
      if (c === "`") return undefined;
      // A variable is text the shell adds. Only at the start of a JavaScript
      // string, as in '$DIR/', is it data; `$` before a non-name is itself.
      if (c === "$" && isWordChar(content[i + 1] ?? "") && content[i - 1] !== "'") return undefined;
      if (c === "$" && (content[i + 1] === "{" || content[i + 1] === "(")) return undefined;
    }
    text += c;
  }
  return undefined;
}

function plain(program: string): boolean {
  for (let i = 0; i < program.length; i++) {
    const c = program[i];
    if (c === "\\") {
      // '\x65val', '\u0065val' and '\145val' spell a name no word check sees.
      const next = program[i + 1] ?? "";
      if (next === "x" || next === "u" || next === "\n" || next === "\r" || (next >= "0" && next <= "9")) return false;
      if (next === "\\") i++;
      continue;
    }
    // obj['con' + 'structor'] builds a member name out of pieces.
    if (c === "[" && isQuote(program[i + 1] ?? "")) {
      const close = program.indexOf(program[i + 1], i + 2);
      if (close < 0) return false;
      let after = close + 1;
      while (program[after] === " " || program[after] === "\n") after++;
      if (program[after] !== "]" && program[after] !== ",") return false;
    }
  }
  // '\c' is 'c' to JavaScript, so names are read with backslashes dropped too.
  return knownWords(program) && knownWords(program.replaceAll("\\", ""));
}

function knownWords(text: string): boolean {
  for (let i = 0; i < text.length;) {
    if (!isWordChar(text[i])) { i++; continue; }
    let end = i;
    while (end < text.length && isWordChar(text[end])) end++;
    const name = text.slice(i, end);
    if (POWER.has(name)) return false;
    if (name === "require" && !safeRequire(text, end)) return false;
    if (name === "global" && !safeGlobal(text, i, end)) return false;
    if (name === "process" && !safeProcess(text, end)) return false;
    i = end;
  }
  return true;
}

/** require('fs') and nothing else: no alias, no computed name, no other module. */
function safeRequire(text: string, at: number): boolean {
  if (text[at] !== "(" || !isQuote(text[at + 1] ?? "")) return false;
  const close = text.indexOf(text[at + 1], at + 2);
  return close > 0 && text[close + 1] === ")" && SAFE_MODULES.has(text.slice(at + 2, close));
}

/**
 * `global` is also an ordinary variable name. `const global = ...` and
 * `global.data` are fine either way: the member is a word this check reads
 * too. Passing it on or indexing it could reach anything.
 */
function safeGlobal(text: string, start: number, end: number): boolean {
  const dot = text[end] === "?" ? end + 1 : end;
  if (text[dot] === "." && isWordChar(text[dot + 1] ?? "")) return true;
  const declared = ["const ", "let ", "var "].some((word) => text.endsWith(word, start));
  return declared && text.startsWith(" = ", end);
}

function safeProcess(text: string, at: number): boolean {
  if (text[at] !== ".") return false;
  let end = at + 1;
  while (end < text.length && isWordChar(text[end])) end++;
  return PROCESS_MEMBERS.has(text.slice(at + 1, end));
}

/**
 * Whether the inline program that starts after `commandAt` can be read whole
 * and does nothing the payload rule is about.
 */
export function plainInlineProgram(content: string, commandAt: number, matched: string): boolean {
  let open = 0;
  while (open < matched.length && matched[open] !== '"' && matched[open] !== "'") open++;
  // An escaped quote puts the command inside another string.
  if (open === matched.length || matched[open - 1] === "\\") return false;
  const program = programText(content, commandAt + open);
  return program !== undefined && plain(program);
}
