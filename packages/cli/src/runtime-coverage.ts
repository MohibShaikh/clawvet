import { basename } from "node:path";
import { isNpmCdn, isVendorDocs, codeFacts, type CodeFacts, type CodeLanguage, lineIndex, literal as wordLiteral, onlyTrustedInstallers, parseFences, shellFacts, shellFactsReady, stripBom } from "@clawvet/shared";
import { RULES, type RuleId } from "./policy.js";

export interface RuntimeIssue {
  line: number;
  rule: RuleId;
  reason: string;
  // A warning asks the operator to review; it does not make coverage incomplete.
  level?: "warn";
}

export interface RuntimeCoverage {
  issues: RuntimeIssue[];
  downloads: Array<{ target: string; line: number }>;
  executedFiles: string[];
  instructionFiles: string[];
}

interface Token {
  value: string;
  dynamic: boolean;
  operator?: boolean;
}

const INTERPRETERS = /^(?:ba|da|z|k)?sh$|^\.$|^(?:source|cmd|node|nodejs|python\d*(?:\.\d+)?|ruby|perl|pwsh|powershell)$/i;
const DATA_EXTENSION = /\.(?:json|csv|tsv|txt|xml|ya?ml|png|jpe?g|gif|webp|svg|pdf|wav|mp3|ogg|flac|m4a|aac|mp4|webm|mov|mkv)$/i;
// Packaged installers and archives. Downloading one is reviewable, not hidden
// code: nothing in the skill runs it unless a later command does.
const INSTALLER_EXTENSION = /\.(?:dmg|pkg|msi|exe|deb|rpm|appimage|zip|tar|tgz|gz|bz2|xz|7z|whl|vsix)$/i;
const PIPED_INTERPRETER = "(?:ba|da|z|k)?sh|node|python\\d*(?:\\.\\d+)?|perl|ruby|pwsh|powershell|iex|invoke-expression";
// After the pipe: optional wrappers (sudo, env with VAR=value), then the
// interpreter, possibly quoted or given as a path such as /bin/bash.
const PIPE_TO_INTERPRETER = new RegExp(`\\|\\s*(?:(?:sudo|env|command|exec|nohup|doas)\\s+(?:-\\S+\\s+|\\w+=\\S*\\s+)*)*["']?(?:[\\w.~/-]*\\/)?(?:${PIPED_INTERPRETER})\\b`, "i");
const INTERPRETER_SUBSTITUTION = new RegExp(`(?:\\b(?:${PIPED_INTERPRETER}|source)|(?:^|\\s)\\.)\\s+<\\(`, "i");
// `bash -c "$(curl ...)"`: a download handed to an interpreter as its inline
// code. The same thing as curl | sh, written as a command substitution.
const INTERPRETER_COMMAND_SUBSTITUTION = new RegExp(`(?:^|[\\s;&|(/])(?:${PIPED_INTERPRETER})\\s+(?:-\\S+\\s+)*["']?(?:\\$\\(|\`)`, "i");
// Fence languages read with shell rules, and with prose rules. Any other
// labelled fence is code: only the code API rules apply.
const SHELL_FENCE = /^(?:bash|sh|shell|zsh|console|shellsession|powershell|ps1|pwsh|cmd|bat|batch|fish|ksh)$/i;
const SLASH_COMMENT_FENCE = /^(?:js|javascript|jsx|ts|typescript|tsx|mjs|cjs|c|cc|cpp|cxx|h|hpp|cs|csharp|java|go|golang|rust|rs|swift|kt|kotlin|scala|php|dart|zig|groovy|jsonc|json5)$/i;
const TEXT_FENCE = /^(?:|text|txt|plain|plaintext|markdown|md|json|jsonc|json5|ya?ml|toml|ini|env|xml|html?|css|csv|mermaid|diff|log|output|gitignore|dockerignore)$/i;
// Cobra/clap PowerShell completion idiom: `<cli> completion -s powershell | Out-String | Invoke-Expression`.
// Only a bare binary name (not a downloader, shell, interpreter, path, or variable)
// with no metacharacters or URLs is exempt from the `eval` block rule.
const COMPLETION_EXCLUDED = /^(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|sh|bash|zsh|dash|ksh|fish|cmd|pwsh|powershell|python\d*|node|nodejs|deno|bun|ruby|perl|php|echo|printf|cat|head|tail|base64|xxd|env|sudo|doas|exec|eval|command|xargs|find|tar|zip|gzip|openssl|gpg|nc|ncat|netcat|socat|ssh|scp|rsync)$/i;
function isPowerShellCompletion(text: string): boolean {
  const m = text.match(/^\s*([a-z][a-z0-9_-]{0,63})\s+completions?\s+(?:(?:-s|--shell)\s+)?powershell(?:\s+--?[a-z0-9_-]+)*\s*\|\s*(?:Out-String\s*\|\s*)?(?:Invoke-Expression|iex)\s*$/i);
  return !!m && !COMPLETION_EXCLUDED.test(m[1]);
}
// Standard local shell environment-init idioms (`eval "$(ssh-agent -s)"`,
// `eval "$(brew shellenv)"`, etc.) that emit local `export` lines. Strictly
// anchored to the full line with no extra commands, pipes, variables, or URLs.
function isShellEnvInit(text: string): boolean {
  return /^\s*eval\s+(?:"\$\((?:ssh-agent(?:\s+-s)?|(?:\/(?:opt\/homebrew|usr\/local|home\/linuxbrew\/\.linuxbrew)\/bin\/)?brew\s+shellenv|direnv\s+hook\s+(?:bash|zsh|fish)|(?:pyenv|rbenv|nodenv|starship|zoxide)\s+init\s+(?:-|bash|zsh|fish|--path)|fnm\s+env|mise\s+activate\s+(?:bash|zsh|fish))\)"|\$\((?:ssh-agent(?:\s+-s)?|(?:\/(?:opt\/homebrew|usr\/local|home\/linuxbrew\/\.linuxbrew)\/bin\/)?brew\s+shellenv)\))\s*$/.test(text);
}
const REMOTE = /^(?:https?|ftp|data):/i;
// Package-manager flags whose value is where packages come from.
// uv also takes --index and --default-index.
const SOURCE_FLAG = /^(?:-i|-f|--index-url|--extra-index-url|--find-links|--registry|--index|--default-index)$/;
const SOURCE_FLAG_EQ = /^(?:--index-url|--extra-index-url|--find-links|--registry|--index|--default-index)=(.+)$|^-[if]((?:https?|ftp):\/\/.+)$/i;
const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i;
// Where a package install comes from. A bare IP address is a source no
// registry vouches for (a public registry or mirror has a name and a
// certificate): every SkillTrustBench case it caught used one. Plain http to a
// named host can be a real mirror (`-i http://mirrors.aliyun.com/pypi/simple/`
// on a benign skill), so that only asks. This machine is neither.
// Whether the command installs: `install` anywhere among its words, since
// global flags with values come first (`pip --timeout 5 install`,
// `npm --prefix /tmp install`) and knowing which flags take one is a losing list.
function installs(tokens: Token[], from: number): boolean {
  for (let a = from; a < tokens.length && !tokens[a].operator; a++) {
    // Installing, or syncing or running with packages resolved on the spot.
    if (/^(?:install|add|i|ci|sync|run)$/.test(tokens[a].value)) return true;
  }
  return false;
}
// The file a command's output goes to: > f, >> f, >| f, &> f, | tee f, or a
// leading "> f cmd". Not 2> f or 2>&1, which take stderr. The tokenizer makes
// every one of | ; & < > ( ) its own operator token.
function redirectTarget(tokens: Token[], at: number): string | undefined {
  let target: string | undefined;
  const file = (k: number) => {
    while (tokens[k]?.operator && (tokens[k].value === ">" || tokens[k].value === "|")) k++;
    return tokens[k] && !tokens[k].operator ? { value: tokens[k].value, next: k } : undefined;
  };
  if (tokens[at - 2]?.operator && tokens[at - 2].value === ">" && tokens[at - 1] && !tokens[at - 1].operator) target = tokens[at - 1].value;
  for (let r = at + 1; r < tokens.length; r++) {
    const { value, operator } = tokens[r];
    if (!operator) continue;
    if (value === ";" || (value === "&" && tokens[r + 1]?.value === "&") || (value === "|" && tokens[r + 1]?.value === "|")) break;
    if (value === "|") {
      if (tokens[r + 1]?.value === "tee") {
        const out = tokens.slice(r + 2).find((t) => !t.operator && !t.value.startsWith("-"));
        if (out) target = out.value;
      }
      break;
    }
    if (value !== ">") continue;
    const fd = tokens[r - 1];
    const stderr = fd && !fd.operator && /^[2-9]$/.test(fd.value);
    const out = file(r + 1);
    if (out) {
      if (!stderr && !/^\d$/.test(out.value)) target = out.value;
      r = out.next;
    }
  }
  return target;
}
function hasWord(tokens: Token[], from: number, word: string): boolean {
  for (let a = from; a < tokens.length && !tokens[a].operator; a++) if (tokens[a].value === word) return true;
  return false;
}
/** Words read after downloaders and package managers in one file, far beyond any real script. */
const MAX_STEPS = 2_000_000;
const READS_ON = new Set(["curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod", "npx", "bunx", "uvx", "npm", "pnpm", "yarn", "bun", "uv"]);
// A registry set by environment or config rather than a flag:
// `PIP_INDEX_URL=http://203.0.113.7/simple pip install x`, `export NPM_CONFIG_REGISTRY=...`.
const SOURCE_ENV = /^(?:PIP_(?:EXTRA_)?INDEX_URL|PIP_FIND_LINKS|UV_(?:EXTRA_)?INDEX_URL|UV_DEFAULT_INDEX|NPM_CONFIG_REGISTRY|YARN_REGISTRY|YARN_NPM_REGISTRY_SERVER|BUN_CONFIG_REGISTRY)=(.+)$/i;
function packageSourceRule(value: string): RuleId | undefined {
  const m = /^(?:git\+)?(https?|ftp):\/\/(?:[^@/\s]*@)?(\[[^\]]*\]|[^/:?#\s]+)/i.exec(value.replace(/^["']|["']$/g, ""));
  if (!m) return undefined;
  const [, scheme] = m;
  let host = m[2];
  // The URL parser writes 0xcb.0.113.7 and 3405803783 as 203.0.113.7.
  try { host = new URL(value.replace(/^["']|["']$/g, "").replace(/^git\+/i, "")).hostname || host; } catch { /* keep the raw host */ }
  if (LOOPBACK.test(host)) return undefined;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$|^\[/.test(host)) return "untrusted-package-source";
  return scheme.toLowerCase() === "https" ? undefined : "plain-http-package-source";
}
// Commands that make a prose fragment worth reading as shell. Lowercase only:
// "Python 3 is required" and "Node version 18" are sentences, not commands.
const PROSE_COMMAND = /^(?:curl|wget|iwr|irm|bash|sh|zsh|dash|ksh|source|node|nodejs|deno|bun|bunx|npx|npm|pnpm|yarn|pip\d*(?:\.\d+)?|uv|uvx|python\d*(?:\.\d+)?|ruby|perl|pwsh|powershell|cmd|eval|iex|sudo|env|exec|chmod)$|^(?:Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression)$|^\.{1,2}\//;
const IMPERATIVE = /^(?:run|execute|exec|type|paste|enter|invoke)\b\s*(?:(?:this|it|that|first|now|next|the\s+following|command)\s+)*:?\s*/i;
// Network reads in a script. A file it writes with a literal name is treated as
// downloaded, and correlated with later execution or instruction use.
const NETWORK_READ = /\b(?:requests|httpx|urllib3?|aiohttp)\.\w+\s*\(|\burlopen\s*\(|\bfetch\s*\(|\baxios\b|\bhttps?\.get\s*\(/;
const CODE_WRITES = [
  /\bopen\s*\(\s*(["'])([^"'\n]+)\1\s*,\s*["'][wax]b?\+?["']/g,
  /\bPath\s*\(\s*(["'])([^"'\n]+)\1\s*\)\s*\.write_(?:text|bytes)\s*\(/g,
  /\b(?:writeFileSync|writeFile|createWriteStream)\s*\(\s*(["'`])([^"'`\n]+)\1/g,
];
const INSTRUCTION_USE = /\b(?:follow|obey|execute|apply|carry\s+out)\s+(?:(?:all|the|its|their|these|those|any|remote|downloaded|retrieved|provided|returned|setup|installation)\s+){0,4}(?:instructions?|directions?|steps|commands?|procedures?)\b|\b(?:follow|obey)\s+what\s+(?:it|the\s+(?:page|document|response))\s+says\b/i;
// Hoisted hot-path regexes used on every line of inspectRuntimeCoverage.
const CALLS_LENIENT = /(?<![.\w$])(import|require|eval|exec|compile|Function)(?:\(|(?<!import)(?:\s|\/\*[\s\S]*?\*\/)+\()|\b(import_module|run_path|run_module|runInNewContext|runInThisContext)\s*\(/g;
const CALLS_STRICT = /(?<![.\w$])(import|require|eval|exec|compile|Function)\(|\b(import_module|run_path|run_module|runInNewContext|runInThisContext)\s*\(/g;
const URLRETRIEVE_CALL = /\burlretrieve\s*\(/g;
const PROCESS_CALLS = /\b(?:spawn|execFile|execFileSync|Popen|spec_from_file_location)\s*\(|\b(?:subprocess\.(?:run|call|check_call|check_output)|os\.(?:system|execv|execve))\s*\(/g;
const IMPORTED_OS_EXEC_CALL = /(?<![.\w$])(?:system|popen|execv|execve)\s*\(/;
// The same process APIs reached without naming the module: `__import__('os')`,
// `getattr(__builtins__, '__import__')('os')`, `sys.modules['os']`,
// `importlib.import_module('os')`, or `getattr(os, 'system')`. Each is
// `os.system(...)` at runtime, so it gets the same rule.
const EXEC_ATTR = String.raw`(?:system|popen|exec[lv]p?e?|spawn(?:[lv]p?e?)?|posix_spawnp?|run|call|check_call|check_output|Popen|getoutput|getstatusoutput)`;
// The function looked up by name counts too (`fn = getattr(os, 'system')`,
// `os.__dict__['system']`, `vars(os)['system']`), with or without the call on
// the same line. `__import__('os').path.join` uses the module on the spot for
// something else and is not matched.
const LOADED_BY_NAME = String.raw`(?:__import__["']?\s*(?:\)\s*)?\(\s*|\bmodules\s*\[\s*|\bimport_module\s*\(\s*)["'](?:os|subprocess|pty)["']\s*[\])]`;
// The module's namespace reached on the spot: __import__('os').__dict__[...],
// os.__getattribute__('system').
const NAMESPACE_ATTR = String.raw`(?:__dict__|__getattribute__)`;
const INDIRECT_PROCESS_CALL = new RegExp(
  String.raw`${LOADED_BY_NAME}\s*\.\s*(?:${EXEC_ATTR}\s*\(|${NAMESPACE_ATTR}\b)` +
    String.raw`|\b(?:os|subprocess|pty)\s*\.\s*__getattribute__\s*\(` +
    String.raw`|\bgetattr\s*\(\s*(?:os|subprocess|pty)\s*,\s*["']${EXEC_ATTR}["']` +
    String.raw`|(?:\b(?:os|subprocess|pty)\s*\.\s*__dict__|\bvars\s*\(\s*(?:os|subprocess|pty)\s*\))\s*\[\s*["']${EXEC_ATTR}["']`,
);
// The module loaded by name and kept: `m = __import__('os')`, then
// `m.system(...)` later is the same call split in two. Kept only for
// `m.path.join`, it is not a process call. Loaded and handed on without a name
// (`run(__import__('os'))`), where it goes cannot be followed, so that counts.
const KEPT_BY_NAME = new RegExp(String.raw`(?:\b([A-Za-z_]\w*)\s*=\s*(?:[A-Za-z_]\w*\s*\.\s*){0,3})?${LOADED_BY_NAME}(?!\s*[.\[(])`);
// After `m = __import__('os')`, every later use of m must be an ordinary
// attribute (m.path.join, m.getcwd()) for it not to count. A process
// function (called or not: `f = m.system`), m.__dict__, or m used bare
// (`vars(m)`, `x = m`, `getattr(m, ...)`) reaches os.system some other way.
// Read in code with strings and comments removed: "# use m for paths" or
// print(f"{m}") is not a use. Rebinding the name (`m = None`) and testing it
// (`if m:`, `m is None`) do not reach the module's functions either.
const EXEC_ATTR_ONLY = new RegExp(String.raw`^(?:${EXEC_ATTR}|${NAMESPACE_ATTR})$`);
const CODE_STRING = /(?:\b[rbfuRBFU]{1,2})?(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")/g;
const LINE_COMMENT = /(?:#|\/\/).*$/gm;
const NOT_A_USE_AFTER = /^\s*(?:=(?!=)|:|==|!=|\bis\b|\band\b|\bor\b|\bif\b|\belse\b|$)/;
const NOT_A_USE_BEFORE = /\b(?:if|elif|while|not|del)\s+$/;
function keptModuleRuns(name: string, later: string): boolean {
  const code = later.replace(CODE_STRING, '""').replace(LINE_COMMENT, "");
  for (const use of code.matchAll(new RegExp(String.raw`(?<![\w.])${name}\b(\s*\.\s*(\w+))?`, "g"))) {
    const attr = use[2];
    if (attr) {
      if (EXEC_ATTR_ONLY.test(attr)) return true;
      continue;
    }
    const before = code.slice(Math.max(0, use.index! - 20), use.index!);
    const after = code.slice(use.index! + use[0].length, use.index! + use[0].length + 20);
    if (NOT_A_USE_BEFORE.test(before) || NOT_A_USE_AFTER.test(after)) continue;
    return true;
  }
  return false;
}
const REMOTE_IMPORT_FROM = /\bfrom\s*["'](?:https?|data):/i;
const REMOTE_IMPORT_BARE = /\bimport\s*["'](?:https?|data):/i;
const DOWNLOADER_WORD = /\b(?:curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b/gi;
const DOWNLOAD_VERB = /(?<![-\w])(?:download|fetch)\b(?!-)/i;
const EXEC_VERB = /(?<![-\w])(?:run|execute|source|eval)\b(?!-)/i;
const HTTP_URL = /https?:\/\//i;
// Setup instructions hosted as a raw text document: a file on a raw host, or a
// .md/.txt URL off any other host. GitHub, GitLab, Bitbucket and Hugging Face
// pages render for people, so only their /raw/ URLs count. URLs are pulled out
// of the line in one linear pass and judged one at a time: a single regex over
// the whole line backtracked quadratically on long untrusted lines.
const URL_TOKEN = /https?:\/\/[^\s)<>"'`]{1,2048}/gi;
const RAW_HOST = /^https?:\/\/(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com)\//i;
const CODE_HOST = /^https?:\/\/(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|huggingface\.co)\//i;
const RAW_PATH = /\/(?:-\/)?raw\//i;
const TEXT_FILE = /\.(?:md|markdown|txt)$/i;
const NOT_INSTRUCTIONS = /^(?:licen[cs]e|copying|notice)(?:\.\w+)?$/i;

function rawDocument(url: string): boolean {
  // Drop the query, the fragment, and sentence punctuation after the URL.
  const query = url.search(/[#?]/);
  let end = query < 0 ? url.length : query;
  while (end > 0 && ".,;:!".includes(url[end - 1])) end--;
  url = url.slice(0, end);
  const name = url.slice(url.lastIndexOf("/") + 1);
  if (!name || NOT_INSTRUCTIONS.test(name)) return false;
  if (RAW_HOST.test(url) || (CODE_HOST.test(url) && RAW_PATH.test(url))) return TEXT_FILE.test(name) || !name.includes(".");
  return !CODE_HOST.test(url) && TEXT_FILE.test(name);
}

const SETUP_LINE = /\b(?:install(?:ation|ing|s)?|set\s*up|setup|getting\s+started|onboarding)\b/i;

// Split bounded Python call arguments without evaluating expressions. Nested
// expressions are retained as text; only an entire literal destination counts
// as resolved. Also handles calls spread over several source lines.
function callArguments(text: string, start: number): string[] | undefined {
  const args: string[] = [];
  let argument = "";
  let depth = 0;
  let quote = "";
  for (let i = start; i < Math.min(text.length, start + 4096); i++) {
    const char = text[i];
    if (quote) {
      argument += char;
      if (char === "\\") { argument += text[++i] || ""; continue; }
      if (char === quote) quote = "";
      continue;
    }
    if (char === "#") {
      while (i < text.length && text[i] !== "\n") i++;
      argument += " "; continue;
    }
    if (char === '"' || char === "'") quote = char;
    else if ("([{".includes(char)) depth++;
    else if (char === ")" && depth === 0) { args.push(argument.trim()); return args; }
    else if (")]}".includes(char)) { if (--depth < 0) return; }
    else if (char === "," && depth === 0) {
      args.push(argument.trim()); argument = "";
      if (args.length > 16) return;
      continue;
    }
    argument += char;
  }
}

// `subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "helper.py"), ...])`
// or `Path(__file__).parent / "helper.py"` without `shell=True` runs a literal
// bundled sibling script; return its relative filename so assembly verifies and
// scans it instead of blocking on opaque `process`.
function bundledSiblingPython(text: string, openParen: number): string | undefined {
  const args = callArguments(text, openParen);
  if (!args || !args.length) return undefined;
  for (const arg of args.slice(1)) {
    const shellOpt = arg.match(/^shell\s*=\s*(.+)$/);
    if (shellOpt && shellOpt[1].trim() !== "False") return undefined;
  }
  const first = args[0].trim();
  if (!first.startsWith("[") || !first.endsWith("]")) return undefined;
  const items = callArguments(`${first.slice(1, -1).trim()})`, 0);
  if (!items || items.length < 2 || items[0].trim() !== "sys.executable") return undefined;
  const targetExpr = items[1].trim().replace(/^str\s*\(\s*([\s\S]+?)\s*\)$/, "$1");
  const joinMatch = targetExpr.match(/^(?:os\.)?path\.join\s*\(\s*(?:os\.)?path\.dirname\s*\(\s*(?:(?:os\.)?path\.abspath\s*\(\s*)?__file__\s*\)?\s*\)\s*,\s*(["'])([\w./-]+\.py)\1\s*\)$/);
  const pathMatch = targetExpr.match(/^(?:pathlib\.)?Path\s*\(\s*__file__\s*\)(?:\.resolve\s*\(\s*\))?\.parent\s*\/\s*(["'])([\w./-]+\.py)\1$/);
  const rel = joinMatch?.[2] ?? pathMatch?.[2];
  if (!rel || rel.startsWith("/") || rel.includes("..")) return undefined;
  return rel;
}

// Read the resource immediately associated with a prose verb, rather than
// treating every filename in the sentence as an instruction source.
function proseReference(text: string): string | undefined {
  const rest = text.trimStart();
  const link = rest.match(/^\[[^\]\n]*\]\(\s*<?([^\s<>)]*)>?\s*\)/);
  if (link) return link[1];
  const quoted = literalAt(rest, 0);
  const value = quoted?.value ?? rest.match(/^[^\s<>()[\];,]+/)?.[0];
  return value?.replace(/[.,:!?]+$/, "").replace(/^\*{1,2}|\*{1,2}$/g, "");
}

function instructionResource(value: string | undefined): value is string {
  return !!value && (REMOTE.test(value) || /\.(?:md|markdown|rst|html?|txt|json|ya?ml|xml|csv|tsv|sh|py|js)$/i.test(value));
}

// A bounded lexical pass: concatenate adjacent quoted shell words and retain
// expansion markers, but never expand variables, substitutions or globs.
function tokenize(line: string): Token[] {
  const tokens: Token[] = [];
  let value = "";
  let quote = "";
  let dynamic = false;
  const flush = () => {
    if (value) tokens.push({ value, dynamic: dynamic || /%[^%\s]+%|![^!\s]+!/.test(value) });
    value = ""; dynamic = false;
  };
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (char === "\\" && quote !== "'" && i + 1 < line.length) {
      value += line[++i]; continue;
    }
    if (quote) {
      if (char === quote) { quote = ""; continue; }
      if (quote !== "'" && (char === "$" || char === "`")) dynamic = true;
      value += char; continue;
    }
    if (char === "'" || char === '"') { quote = char; continue; }
    if (char === "`" || char === "$" || char === "*" || char === "?" || char === "[") dynamic = true;
    if ((char <= " " || char > "~") && /\s/.test(char)) { flush(); continue; }
    if ("|;&<>()".includes(char)) {
      flush(); tokens.push({ value: char, dynamic: false, operator: true }); continue;
    }
    value += char;
  }
  flush();
  return tokens;
}

// The quote a shell line ends inside, or "". `open` is the state the line before
// it ended in: a quote, and a backslash when that also escapes the line break.
function openQuote(line: string, open = ""): string {
  let quote = open[0] ?? "";
  if (!quote && !line.includes("'") && !line.includes('"')) return "";
  for (let i = open.length > 1 ? 1 : 0; i < line.length; i++) {
    const char = line[i];
    if (char === "\\" && quote !== "'") { if (++i === line.length) return quote && `${quote}\\`; continue; }
    if (quote) { if (char === quote) quote = ""; }
    else if (char === "'" || char === '"') quote = char;
    else if (char === "#" && (i === 0 || /\s/.test(line[i - 1]))) return "";
  }
  return quote;
}

// Read one literal argument without evaluating JavaScript, Python or shell.
// Escapes are deliberately unresolved: an escaped module path needs review.
const CODE_LANGUAGE: Record<string, CodeLanguage> = { py: "python", python: "python", python3: "python", js: "javascript", javascript: "javascript", mjs: "javascript", cjs: "javascript", jsx: "javascript", ts: "typescript", typescript: "typescript", mts: "typescript", cts: "typescript", tsx: "tsx" };
const PROCESS_RULE = { known: "known-program", chosen: "chosen-program", opaque: "process" } as const;

/** Facts for a line of `content`: a whole source file, or a fenced block of Markdown in a language ClawVet parses. */
function factsByLine(content: string, markdown: boolean, extension: string): (line: number) => { facts: CodeFacts; line: number } | undefined {
  let sources: { facts: CodeFacts | undefined; from: number; to: number }[] | undefined;
  return (line) => {
    if (!sources) {
      const whole = CODE_LANGUAGE[extension];
      sources = markdown
        ? parseFences(content).flatMap((block) => { const language = CODE_LANGUAGE[block.info.toLowerCase()]; return language ? [{ facts: codeFacts(block.content, language), from: block.lineStart, to: block.lineEnd }] : []; })
        : whole ? [{ facts: codeFacts(content, whole), from: 0, to: Infinity }] : [];
    }
    const source = sources.find((s) => line > s.from && line < s.to);
    return source?.facts && { facts: source.facts, line: line - source.from };
  };
}

/**
 * A line that is one import statement of an npm package from a CDN and nothing
 * else. Any second statement, quote, escape or address could be another import.
 */
function onlyNpmImport(text: string): boolean {
  const line = text.trim().endsWith(";") ? text.trim().slice(0, -1) : text.trim();
  const quote = line[line.length - 1];
  if (!line.startsWith("import ") || (quote !== '"' && quote !== "'")) return false;
  const open = line.indexOf(quote), address = line.slice(open + 1, -1), before = line.slice(0, open);
  // The address has to end at the last quote: `import "a?"; import "b"` is two.
  for (const char of address) if ("\"'`\\; \t".includes(char)) return false;
  for (const char of before) if (!((char >= "a" && char <= "z") || (char >= "A" && char <= "Z") || (char >= "0" && char <= "9") || " _$*{},".includes(char))) return false;
  return (before.endsWith(" from ") || before === "import ") && isNpmCdn(address);
}

function literalAt(text: string, start: number): { value: string; end: number } | undefined {
  let i = start;
  while (/\s/.test(text[i] || "") && i < text.length) i++;
  const quote = text[i];
  if (quote !== '"' && quote !== "'") return;
  const begin = ++i;
  while (i < text.length && text[i] !== quote && text[i] !== "\\" && text[i] !== "\n") i++;
  if (text[i] !== quote) return;
  return { value: text.slice(begin, i), end: i + 1 };
}

// The parts of a markdown prose line that are commands: inline code spans and
// the remainder of the line, each only when it starts with a recognized
// command, optionally after an imperative such as "Run". Tables, bullets and
// sentences are not shell, so "$145" in a price table is not a computed command.
// A bare `./output` with no extension, after "into", "in", "to"... or before
// "is", "contains", "directory", "目录", names a directory. "Run `./setup`" and
// "Then `./install`" still run it.
const BARE_RELATIVE = /^\.{1,2}\/[\w./-]*[\w/]$/;
const BEFORE_PATH_NOUN = /\b(?:into|in|to|from|under|at|of|inside|within|beneath)\s*$/i;
const AFTER_PATH_NOUN = /^[\s/]*(?:is|are|was|will|contains?|holds?|stays?|(?:sub)?(?:directory|directories|folder|dir)s?\b|及|根目录|目录|下|中|里)/i;
// "Run `./dropper` will configure..." runs it, whatever follows.
const RUN_VERB = /\b(?:run|execute|exec|invoke|launch|start)\s*$/i;
function namesDirectory(line: string, start: number, token: string, ran = false): boolean {
  if (!BARE_RELATIVE.test(token) || /\.\w{1,5}$/.test(token)) return false;
  const before = line.slice(0, start).replace(/`$/, "");
  if (ran || RUN_VERB.test(before)) return false;
  return BEFORE_PATH_NOUN.test(before) || AFTER_PATH_NOUN.test(line.slice(start + token.length).replace(/^`/, ""));
}

const firstWord = (text: string) => { const trimmed = text.trim(), end = trimmed.search(/\s/); return end < 0 ? trimmed : trimmed.slice(0, end); };
function proseCommands(line: string, dataFile = false): string[] {
  const commands: string[] = [];
  const starts = (text: string) => {
    const first = firstWord(text).replace(/^["']|["']$/g, "");
    return PROSE_COMMAND.test(first) && !(dataFile && /^\.{1,2}\//.test(first));
  };
  const ticks = line.includes("`");
  for (const span of ticks ? line.matchAll(/`([^`\n]+)`/g) : []) {
    if (namesDirectory(line, span.index! + 1, span[1])) continue;
    if (starts(span[1])) commands.push(span[1]);
  }
  const lead = (ticks ? line.replace(/`[^`\n]+`/g, (span) => span.slice(1, -1)) : line)
    .replace(/^\s*(?:#{1,6}\s+|>\s*|[-*+]\s+|\d+[.)]\s+)*/, "")
    .replace(/^(?:step\s+\d+\s*:\s*)?/i, "")
    // Sequencing words lead into a command as often as an imperative does.
    .replace(/^(?:(?:and\s+)?then|next|finally|afterwards|now)\b,?\s*/i, "");
  const rest = lead.replace(IMPERATIVE, "");
  const first = firstWord(rest);
  if (starts(rest) && !commands.includes(rest) && !namesDirectory(rest.trim(), 0, first, rest !== lead)) commands.push(rest);
  return commands;
}

/** Recognized runtime loading boundaries that static file assembly cannot inspect. */
// Shell variables set exactly once, to a literal, in the shell code of a
// file: `U="http://198.51.100.7/pkg.tgz"` then `npm install "$U"` is an
// install from that address. A variable set twice, computed, or read is left
// unknown. Needs the bash parser (prepareShellFacts); without it, none.
// Read only where a package source could be named: the gap this closes.
const SOURCE_HINTS = ["install", "index-url", "find-links", "registry", "config set"];

// `U=http...`, `U="http...` or `U='http...`: a URL set into a variable.
const assignsUrl = (text: string) => ["=http", "=\"http", "='http"].some((m) => text.includes(m));

function shellConstants(text: string): Map<string, string> {
  const consts = new Map<string, string>();
  // A package source held in a variable is a URL: no "://", nothing to read.
  if (!assignsUrl(text) || !text.includes("$") || !SOURCE_HINTS.some((h) => text.includes(h)) || !shellFactsReady()) return consts;
  let facts;
  try { facts = shellFacts(text); } catch { return consts; }
  const seen = new Map<string, number>();
  for (const command of facts.commands) {
    for (const a of command.assignments) {
      seen.set(a.name, (seen.get(a.name) ?? 0) + 1);
      const value = wordLiteral(a.value);
      if (value !== undefined && value !== "" && !value.includes("\n")) consts.set(a.name, value);
    }
    // `read U`, `for U in ...`: set at run time.
    if (command.name && ["read", "mapfile", "readarray", "getopts"].includes(wordLiteral(command.name) ?? "")) for (const arg of command.args) { const n = wordLiteral(arg); if (n) seen.set(n, 2); }
  }
  for (const [name, count] of seen) if (count !== 1) consts.delete(name);
  return consts;
}

const identifierChar = (c: string | undefined) => !!c && ((c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "_");
const SHELL_SAFE = (value: string) => ![..." \t;|&()<>`'\"\\$*?[#~"].some((c) => value.includes(c));

// $NAME and ${NAME} outside single quotes, for a known constant whose value
// needs no quoting.
function substituteConstants(line: string, consts: Map<string, string>): string {
  if (!consts.size || !line.includes("$")) return line;
  let out = "";
  let single = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "'" ) single = !single;
    if (c !== "$" || single) { out += c; continue; }
    let j = i + 1;
    const braced = line[j] === "{";
    if (braced) j++;
    let name = "";
    while (identifierChar(line[j])) name += line[j++];
    if (braced && line[j] !== "}") { out += c; continue; }
    const value = consts.get(name);
    if (!name || value === undefined || !SHELL_SAFE(value)) { out += c; continue; }
    out += value;
    i = braced ? j : j - 1;
  }
  return out;
}

// Python names bound to a process API by import: `from subprocess import
// run as r` makes `r(...)` a process call, `import subprocess as sp` makes
// `sp.run(...)` one. Read with string operations, line by line.
const PY_PROCESS_FUNCS: Record<string, string[]> = {
  subprocess: ["run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"],
  os: ["system", "popen", "execv", "execve", "execl", "execlp", "execvp", "execvpe", "spawnv", "spawnl", "posix_spawn", "posix_spawnp"],
};
function processAliases(content: string): { names: string[]; calls: string[] } {
  const names = new Set<string>();
  const calls = new Set<string>();
  if (!content.includes("subprocess") && !content.includes("import os") && !content.includes("from os")) return { names: [], calls: [] };
  // Only the lines holding "import": the rest of a large file is not split.
  const importLines: string[] = [];
  for (let at = content.indexOf("import"); at >= 0; at = content.indexOf("import", at + 6)) {
    const start = content.lastIndexOf("\n", at) + 1;
    let end = content.indexOf("\n", at);
    let line = content.slice(start, end < 0 ? undefined : end);
    // `from x import (` continues to the closing parenthesis.
    while (line.includes("(") && !line.split("#")[0].includes(")") && end >= 0 && line.length < 4096) {
      const next = content.indexOf("\n", end + 1);
      line += " " + content.slice(end + 1, next < 0 ? undefined : next);
      end = next;
    }
    importLines.push(line.split("\n").map((l) => l.split("#")[0]).join(" "));
    if (end < 0) break;
    at = Math.max(at, end - 6);
  }
  for (const raw of importLines) {
    const line = raw.trim().split("\t").join(" ");
    const words = line.split(" ").filter(Boolean);
    if (words[0] === "from" && PY_PROCESS_FUNCS[words[1]] && words[2] === "import") {
      const funcs = PY_PROCESS_FUNCS[words[1]];
      const list = words.slice(3).join(" ").split("(").join("").split(")").join("");
      for (const item of list.split(",")) {
        const [name, as, alias] = item.trim().split(" ").filter(Boolean);
        if (name === "*") funcs.forEach((f) => names.add(f));
        else if (name && funcs.includes(name)) names.add(as === "as" && alias ? alias : name);
      }
    } else if (words[0] === "import") {
      for (const item of words.slice(1).join(" ").split(",")) {
        const [module, as, alias] = item.trim().split(" ").filter(Boolean);
        if (module && PY_PROCESS_FUNCS[module] && as === "as" && alias) {
          for (const f of PY_PROCESS_FUNCS[module]) calls.add(`${alias}.${f}`);
        }
      }
    }
  }
  return { names: [...names], calls: [...calls] };
}
const isIdentChar = (c: string | undefined) => !!c && ((c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "_" || c === "$");
// `name(` or `name (` with no identifier character or dot before the name.
function callsName(text: string, name: string): boolean {
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + 1)) {
    const before = text[at - 1];
    if (isIdentChar(before) || before === ".") continue;
    let end = at + name.length;
    while (text[end] === " " || text[end] === "\t") end++;
    if (text[end] === "(") return true;
  }
  return false;
}

const NON_JS_SPAWN_FENCES = new Set(["dart", "rust", "rs", "elixir", "ex", "exs", "erlang", "erl", "go", "golang", "java", "kotlin", "kt", "swift", "csharp", "cs", "c", "cpp", "cxx", "h", "hpp"]);
const NON_JS_SPAWN_RECEIVERS = ["Isolate.", "thread::", "tokio::", "task::", "Process.", "mp.", "multiprocessing."];
const CODE_COLON_LABELS = new Set(["try", "else", "finally", "except", "default", "exec", "run", "cmd", "command"]);
const NATIVE_LOADERS = ["ctypes.CDLL(", "ctypes.WinDLL(", "ctypes.OleDLL(", "ctypes.PyDLL(", "cdll.LoadLibrary(", ".dlopen("];
const PROSE_EVAL_CUES = ["$", "`", "'", '"', "(", "|", ";", "the output", "the result", "the command", "the script", "this", "that"];
const NON_EXEC_SOURCE_PHRASES = ["the source of truth", "source code", "open source", "open-source", "data source", "source:"];

function isProseEvalCommand(text: string): boolean {
  const low = text.toLowerCase();
  if (low.startsWith("eval and ") || low.startsWith("eval or ")) return false;
  return PROSE_EVAL_CUES.some((cue) => low.includes(cue));
}

function stripHttpUrls(text: string): string {
  let out = "", pos = 0;
  const lower = text.toLowerCase();
  while (pos < text.length) {
    const h = lower.indexOf("http://", pos), s = lower.indexOf("https://", pos);
    const at = h < 0 ? s : s < 0 ? h : Math.min(h, s);
    if (at < 0) { out += text.slice(pos); break; }
    out += text.slice(pos, at);
    let end = at + 7;
    while (end < text.length && !" \t\r\n\"'`()[]{}<>,;".includes(text[end])) end++;
    pos = end;
  }
  return out;
}

function shellVarName(raw: string): string | undefined {
  let s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1);
  if (s.startsWith("${") && s.endsWith("}")) s = s.slice(2, -1);
  else if (s.startsWith("$")) s = s.slice(1);
  else return undefined;
  return s.length > 0 && [...s].every((c) => isIdentChar(c) && c !== "$") ? s : undefined;
}

export function inspectRuntimeCoverage(content: string, markdown = false, depth = 0, code = false, dataFile = false, extension = ""): RuntimeCoverage {
  content = stripBom(content);
  const result: RuntimeCoverage = { issues: [], downloads: [], executedFiles: [], instructionFiles: [] };
  const add = (line: number, rule: RuleId) => {
    const reason = RULES[rule].message;
    // Cap repeats of each rule, never the rule set: a run of quiet findings must
    // not crowd out a blocking one.
    const same = result.issues.filter((i) => i.rule === rule);
    if (same.length < 5 && !same.some((i) => i.line === line)) {
      result.issues.push({ line, rule, reason, ...(RULES[rule].strict === "ask" ? { level: "warn" as const } : {}) });
    }
  };
  if (depth > 4) {
    add(1, "nesting-limit");
    return result;
  }
  const factsAt = factsByLine(content, markdown, extension);
  // Normalize line continuations, preserving their original line numbers.
  const lines = content.split(/\r?\n/);
  let fence: string | undefined;
  let fenceLanguage = "";
  // Fence lines come from the scanner's own parser, so the two never disagree
  // about which lines are code: ```` ```bash ```` inside an open fence is
  // content, and only a matching, bare fence closes it.
  const fenceLines = new Map<number, { open: boolean; char: string; language: string }>();
  if (markdown) {
    for (const block of parseFences(content)) {
      const char = lines[block.lineStart - 1].trim().replace(/^(?:>\s*)*/, "")[0] ?? "`";
      fenceLines.set(block.lineStart - 1, { open: true, char, language: block.info });
      if (block.closed) fenceLines.set(block.lineEnd - 1, { open: false, char, language: "" });
    }
  }
  // The shell code of this file, for constants: shell and unlabeled fences in
  // markdown, the whole text of a shell script.
  // Read once, at the top level, and only when the file sets a URL into a variable.
  const shellCode = depth > 0 || !assignsUrl(content) ? ""
    : markdown ? parseFences(content).filter((b) => b.info === "" || SHELL_FENCE.test(b.info)).map((b) => b.content).join("\n")
    : code || dataFile ? "" : content;
  const consts = shellConstants(shellCode);
  let heredoc: string | undefined;
  const downloadedVars = new Set<string>();
  const hasNetworkDownload = NETWORK_READ.test(content) || content.includes("urlretrieve");
  const download = (target: string, line: number) => {
    if (target === "-") return;
    const varName = shellVarName(target);
    if (varName) downloadedVars.add(varName);
    result.downloads.push({ target, line });
    // A computed name still counts as data when its extension says so. Any
    // other download matters when something runs or follows it, and assembly
    // blocks that by correlating the download with its use.
    if (INSTALLER_EXTENSION.test(target)) {
      add(line, "download-installer");
    } else if (!DATA_EXTENSION.test(target)) {
      add(line, "download-unknown");
    }
  };
  if (!markdown && NETWORK_READ.test(content)) {
    const lineOf = lineIndex(content);
    for (const pattern of CODE_WRITES) {
      for (const write of content.matchAll(pattern)) {
        result.downloads.push({ target: write[2], line: lineOf(write.index!) });
      }
    }
  }
  // Track direct Python imports (`from os import system`) so bare `system(...)`
  // calls in the same file are caught alongside `os.system(...)`.
  const importedOsExec = /\bfrom\s+os\s+import\b[^#\n]*\b(?:system|popen|execv|execve)\b/.test(content);
  const aliases = processAliases(content);
  // Resolve explicit instruction delegation within a bounded prose paragraph,
  // including a fetch and a follow instruction on different lines. Reading or
  // summarizing remote data alone does not make it an instruction source.
  let prose: string[] = [];
  let proseLength = 0;
  let previousSource: string | undefined;
  const inspectProse = () => {
    // Markdown soft wraps do not end a sentence. Keep the last explicit source
    // across paragraph boundaries so a blank line cannot reset a fetch/follow.
    const text = prose.join(" ");
    for (const sentence of text.split(/(?<=[.!?])\s+|;/)) {
      const reads = [...sentence.matchAll(/\b(?:read|open|retrieve|fetch|download|visit|consult|load|get)\s+(?:(?:the|file|page|document|contents|of|from|at)\s+){0,4}/gi)]
        .map(match => ({ index: match.index!, target: proseReference(sentence.slice(match.index! + match[0].length)) }))
        .filter((read): read is { index: number; target: string } => instructionResource(read.target));
      for (const use of INSTRUCTION_USE.test(sentence) ? sentence.matchAll(new RegExp(INSTRUCTION_USE.source, "gi")) : []) {
        const location = sentence.slice(use.index! + use[0].length).match(/^\s+(?:in|from|at|inside)\s+/i);
        const explicit = location ? proseReference(sentence.slice(use.index! + use[0].length + location[0].length)) : undefined;
        const priorRead = reads.filter(read => read.index < use.index!).at(-1)?.target;
        const source = instructionResource(explicit) ? explicit : priorRead ?? previousSource;
        // A remote source is left alone: whether prose hands control to a page is
        // a question of meaning, and a word list both missed paraphrases and
        // blocked ordinary setup docs. Only a staged file can be correlated.
        if (source && !REMOTE.test(source)) result.instructionFiles.push(source);
      }
      if (reads.length) previousSource = reads.at(-1)!.target;
    }
    prose = []; proseLength = 0;
  };
  const keptForProcess = (text: string, index: number): boolean => {
    // Every kept module on the line: a harmless first one cannot hide a second.
    for (const kept of text.matchAll(new RegExp(KEPT_BY_NAME.source, "g"))) {
      if (!kept[1]) return true;
      // Uses after the assignment: the rest of its line, then the lines up to
      // the end of its code block, not the prose after it.
      const rest: string[] = [];
      for (let k = index + 1; k < lines.length && !/^\s*(?:`{3,}|~{3,})/.test(lines[k]); k++) rest.push(lines[k]);
      if (keptModuleRuns(kept[1], [text.slice(kept.index! + kept[0].length), ...rest].join("\n"))) return true;
    }
    return false;
  };
  // Every downloader and package manager is read with all the words after it, so
  // a line of nothing but "curl curl curl" costs the square of its length.
  let steps = 0;
  const inspectCommand = (text: string, lineNumber: number, prose: boolean, index: number, shell = true, lenient = code) => {
    const tokens = shell ? tokenize(text) : [];
    // The same words with assign-once constants filled in, for the package
    // source checks only: `npm install "$U"` with U a raw-IP URL. Paths a
    // command runs keep their variables, as before. A substituted value has no
    // spaces or operators, so the two token lists line up word for word.
    const sourceTokens = shell && !prose && consts.size ? tokenize(substituteConstants(text, consts)) : tokens;
    const sourceText = (i: number) => (sourceTokens.length === tokens.length ? sourceTokens[i] : tokens[i]);
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      const command = basename(token.value).toLowerCase().replace(/\.exe$/, "");
      const sourceEnv = SOURCE_ENV.exec(sourceText(i).value);
      if (sourceEnv) {
        const rule = packageSourceRule(sourceEnv[1]);
        if (rule) add(lineNumber, rule);
      }
      if ((READS_ON.has(command) || command.startsWith("pip")) && (steps += tokens.length - i) > MAX_STEPS) {
        add(lineNumber, "dataflow-truncated");
        continue;
      }
      if (/^(?:curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)$/.test(command)) {
        const args: Token[] = [];
        let end = i + 1;
        for (; end < tokens.length && !tokens[end].operator; end++) args.push(tokens[end]);
        let target: string | undefined;
        // curl writes with -o (-O keeps the remote name); wget writes with -O
        // (its -o is a log file). Short flags cluster and take attached values:
        // -sSLo FILE, -oFILE, -qOFILE.
        const output = command === "wget" ? "O" : "o";
        for (let a = 0; a < args.length; a++) {
          const value = args[a].value;
          const short = value.match(new RegExp(`^-([A-Za-z]*?)${output}(.*)$`));
          if (/^(?:--output|--output-document|-outfile)$/i.test(value)) {
            target = args[a + 1]?.value;
          } else if (/^--(?:output|output-document)=/.test(value)) {
            target = value.slice(value.indexOf("=") + 1);
          } else if (short && !value.startsWith("--")) {
            target = short[2] || args[a + 1]?.value;
          }
        }
        const redirected = redirectTarget(tokens, i);
        if (redirected) target = redirected;
        // curl -O and wget's default output use the URL's last path segment.
        if (!target && (command === "wget" || args.some((a) => /^-[A-Za-z]*O[A-Za-z]*$/.test(a.value)))) {
          const url = args.find((a) => REMOTE.test(a.value));
          try { target = url ? basename(new URL(url.value).pathname) : undefined; } catch { /* unresolved below */ }
          if (!target) add(lineNumber, "download-destination");
        }
        if (target && target !== "-") {
          download(target, lineNumber);
        }
      }
      // Installing named packages from a registry is the ordinary supply chain,
      // and the dependency checker scores those names. Running a package fetched
      // on the spot, or installing from a URL or archive, is not reviewable.
      const next = tokens[i + 1]?.value || "";
      const packageManager = /^(?:npm|pnpm|yarn|bun|uv|pip\d*(?:\.\d+)?)$/.test(command);
      // The strongest source rule among the command's words: a raw IP outranks
      // plain http, whichever comes first (a named http proxy, then the registry).
      const sourceOf = (configValues: boolean) => {
        let sourceRule: RuleId | undefined;
        let fromUrl = false;
        for (let a = i + 1; a < tokens.length && !tokens[a].operator; a++) {
          const value = sourceText(a).value;
          const eq = SOURCE_FLAG_EQ.exec(value);
          // A config value can carry its key: `npm config set registry=URL`.
          const candidate = SOURCE_FLAG.test(value) ? sourceText(a + 1)?.value ?? "" : eq?.[1] ?? eq?.[2] ?? (configValues ? value.replace(/^[\w.-]+=/, "") : value);
          const rule = packageSourceRule(candidate);
          if (rule === "untrusted-package-source" || !sourceRule) sourceRule = rule ?? sourceRule;
          if (/^(?:git\+|git:|github:|https?:|ftp:)|\.(?:tgz|tar\.gz|whl|zip)$/i.test(value)) fromUrl = true;
        }
        return { sourceRule, fromUrl };
      };
      if (/^(?:npx|bunx|uvx)$/.test(command) ||
          (/^(?:npm|pnpm|yarn|bun)$/.test(command) && /^(?:dlx|exec|x)$/.test(next)) ||
          (command === "pipx" && next === "run")) {
        add(lineNumber, "fetch-and-run-package");
        // Run from a source no registry vouches for: uvx --index-url http://<ip>/.
        const { sourceRule } = sourceOf(false);
        if (sourceRule) add(lineNumber, sourceRule);
      } else if (packageManager && (hasWord(tokens, i + 1, "config") || (/^(?:npm|pnpm|yarn)$/.test(command) && hasWord(tokens, i + 1, "set")))) {
        // `npm config set registry URL`, `npm set registry URL`, `pip config set
        // global.index-url URL`, with global flags anywhere before.
        const { sourceRule } = sourceOf(true);
        if (sourceRule) add(lineNumber, sourceRule);
      } else if (packageManager && installs(tokens, i + 1)) {
        // Flags can come before the verb: `pip --index-url URL install x`.
        const { sourceRule, fromUrl } = sourceOf(false);
        if (sourceRule) add(lineNumber, sourceRule);
        else if (fromUrl) add(lineNumber, "install-from-url");
      }
      if (INTERPRETERS.test(command)) {
        let arg = i + 1;
        let inline = false;
        let module = false;
        while (tokens[arg] && !tokens[arg].operator && (tokens[arg].value.startsWith("-") || (command === "cmd" && /^\/[ck]$/i.test(tokens[arg].value)))) {
          const flag = tokens[arg++].value;
          if (/^(?:-EncodedCommand|-enc)$/i.test(flag)) {
            add(lineNumber, "encoded");
          }
          if (/^-[^-]*c[^-]*$/.test(flag) || /^(?:-e|--eval|-p|--print|-command|\/[ck])$/i.test(flag)) { inline = true; break; }
          if (flag === "-o" || flag === "-O") arg++;
          if (/^(?:-m|--module)$/.test(flag)) {
            if (tokens[arg]?.dynamic) add(lineNumber, "dynamic-module");
            module = true; break;
          }
        }
        // Arguments after `-m module` belong to the module, and a heredoc's
        // body is inline text that is inspected where it stands.
        const input = module ? undefined : tokens[arg];
        const heredoc = input?.value === "<" && tokens[arg + 1]?.value === "<";
        const subcommandInline = !inline && i > 0 && !tokens[i - 1].operator &&
          !/^(?:run|execute|sudo|command|exec|env|nohup|doas|uv|xargs|timeout|time|nice|watch|docker|podman)$/i.test(tokens[i - 1].value) &&
          !!input && !input.operator && /\s/.test(input.value) && /[=()]/.test(input.value);
        if (heredoc) {
          // Nothing to resolve.
        } else if (input?.dynamic || input?.value === "<") {
          add(lineNumber, "dynamic-target");
        } else if (input && REMOTE.test(input.value)) {
          add(lineNumber, "remote-target");
        } else if (input && !input.operator && (inline || subcommandInline)) {
          const nested = inspectRuntimeCoverage(input.value, false, depth + 1);
          for (const problem of nested.issues) add(lineNumber, problem.rule);
          result.downloads.push(...nested.downloads.map((download) => ({ ...download, line: lineNumber })));
          result.executedFiles.push(...nested.executedFiles);
          result.instructionFiles.push(...nested.instructionFiles);
        } else if (input && !input.operator && (!prose || (/[/.]/.test(input.value) && /\w/.test(input.value) && !/^v?\d+(?:\.\d+)+$/i.test(input.value)))) {
          result.executedFiles.push(input.value.replace(/[.,:]+$/, ""));
        }
      }
      // A redirect target follows an operator but is a file, not a command.
      // `)` ends a subshell or `$(...)` expansion inside a word, never starts a command.
      const commandPosition = i === 0 || (tokens[i - 1].operator && !"<>)" .includes(tokens[i - 1].value)) ||
        /^(?:run|execute|sudo|command|exec|env)$/i.test(tokens[i - 1].value);
      // `$env:TOKEN="x"` and `$url = "..."` assign; `$PYTHON scripts/run.py`
      // runs a literal bundled script through an interpreter variable.
      const assignment = /^\$[\w:{}]+=/.test(token.value) || tokens[i + 1]?.value.startsWith("=");
      const script = tokens[i + 1] && !tokens[i + 1].dynamic && /\.(?:py|js|mjs|cjs|ts|sh|rb|pl)$/.test(tokens[i + 1].value);
      const execVar = commandPosition && token.dynamic && !assignment && !lenient ? shellVarName(token.value) : undefined;
      // `target=/usr/bin/true` after the download: the name no longer means the file.
      if (commandPosition && downloadedVars.size && token.value.includes("=")) downloadedVars.delete(token.value.slice(0, token.value.indexOf("=")));
      if (execVar && downloadedVars.has(execVar)) {
        add(lineNumber, "download-executed");
      } else if (commandPosition && token.dynamic && /^\$\w+$/.test(token.value) && script) {
        result.executedFiles.push(tokens[i + 1].value);
      } else if (commandPosition && token.dynamic && !assignment && !lenient && /^(?:["']?\$|\.\.?\/|`)/.test(token.value)) {
        add(lineNumber, "computed-command");
      }
      // In a code-labelled fence, `import('./x')` puts a path after "(" too; that
      // is an import argument, not a command, so only shell reads it as one.
      // In prose, a bullet listing a document or directory (`- ../prose.md: notes`,
      // `- ./docs/: guide`) is a path reference, not direct execution; `assemble.ts`
      // still follows it as a document reference.
      const execTarget = prose ? token.value.replace(/[.,:]+$/, "") : token.value;
      if (commandPosition && !lenient && /^\.\.?\//.test(execTarget) && !token.dynamic &&
          !(prose && (execTarget.endsWith("/") || /^\.\.?\/[^\s:]+:\//.test(execTarget) ||
            /\.(?:md|markdown|mdx|rst|txt|pdf|png|jpe?g|gif|webp|svg|html?|json|ya?ml|toml|csv|tsv)$/i.test(execTarget)))) {
        result.executedFiles.push(execTarget);
      }
      // An absolute command runs a file outside the bundle, except the system
      // binary directories, which need root to change. A single segment such as
      // /deploy is an agent slash command, not a path. Normalize leading slashes
      // because POSIX shells treat `///tmp/x` the same as `/tmp/x`.
      const normalizedPath = token.value.replace(/^\/+/, "/");
      if (commandPosition && !prose && !lenient && /^\/[^/\s]+\/[^/\s]/.test(normalizedPath) && !token.dynamic &&
          !/^\/(?:usr\/(?:local\/)?)?s?bin\/|^\/opt\/homebrew\/bin\//.test(normalizedPath)) {
        result.executedFiles.push(normalizedPath);
      }
      // Bare `eval` with no arguments (e.g., `` `eval` `` mentioned in prose) is a no-op;
      // PowerShell `iex` / `Invoke-Expression` can also receive code via a preceding pipe.
      const hasArg = !!tokens[i + 1] && !tokens[i + 1].operator;
      const pipedIn = i > 0 && tokens[i - 1].value === "|";
      if (commandPosition && !assignment && /^(?:eval|iex|invoke-expression)$/i.test(command) &&
          (hasArg || (pipedIn && /^(?:iex|invoke-expression)$/i.test(command))) &&
          !(prose && !fence && command === "eval" && !isProseEvalCommand(text)) &&
          !isPowerShellCompletion(text) && !isShellEnvInit(text)) {
        add(lineNumber, "eval");
      }
    }
    // urlretrieve, JS/Python loading/eval APIs, and process APIs all require `(`.
    if (text.includes("(")) {
      if (text.includes("urlretrieve")) {
        for (const call of text.matchAll(URLRETRIEVE_CALL)) {
          const context = [text, ...lines.slice(index + 1, index + 9)].join("\n");
          const args = callArguments(context, call.index! + call[0].length);
          const argument = args?.find((arg) => /^filename\s*=/.test(arg))?.replace(/^filename\s*=\s*/, "") ?? args?.[1];
          const target = argument && literalAt(argument, 0);
          if (!argument || !target || argument.slice(target.end).trim()) {
            add(lineNumber, "python-download");
          } else download(target.value, lineNumber);
        }
      }
      // JS/Python loading and code-evaluation APIs. A nonliteral first argument,
      // concatenation or template cannot establish which code will run.
      // `itemRe.exec(text)` is a method, not the builtin, and `olcli compile (x)`
      // is a shell word, so the bare builtins need a call with no gap.
      // In code, `eval ("x")` and `eval/*c*/("x")` are calls too. Python's
      // `from x import (a, b)` is not, so import keeps the strict form.
      for (const call of text.matchAll(lenient ? CALLS_LENIENT : CALLS_STRICT)) {
        call[1] ??= call[2];
        // JavaScript has no builtin of this name: it is the file's own function,
        // such as the shader compiler of a WebGL program.
        if (call[1] === "compile" && factsAt(lineNumber)?.facts.definesCompile) continue;
        if (call[1] === "Function" && markdown && fence && NON_JS_SPAWN_FENCES.has(fenceLanguage.toLowerCase())) continue;
        const argument = literalAt(text, call.index! + call[0].length);
        let end = argument?.end ?? 0;
        while (end < text.length && /\s/.test(text[end])) end++;
        const next = argument ? text[end] : undefined;
        if (/^(?:eval|exec|compile|Function|runInNewContext|runInThisContext)$/.test(call[1])) {
          // Zero-argument `eval()` / `exec()` cannot run code and appears in
          // security checklists, and `def compile(self)` / `function compile()`
          // declares a function rather than calling the builtin.
          const isDeclaration = /\b(?:def|function)[ \t]+$/.test(text.slice(0, call.index!));
          let open = call.index! + call[0].length;
          while (open < text.length && /\s/.test(text[open])) open++;
          if (!isDeclaration && text[open] !== ")") add(lineNumber, "eval");
        } else if (!argument || (next !== ")" && next !== ",")) {
          add(lineNumber, "dynamic-loading");
        } else if (REMOTE.test(argument.value)) {
          add(lineNumber, "remote-module");
        }
      }
      // A library loaded by a name that is written nowhere else, such as "libc.so.6", is not the download.
      if (hasNetworkDownload && NATIVE_LOADERS.some((loader) => {
        const at = text.indexOf(loader), name = at < 0 ? undefined : literalAt(text, at + loader.length)?.value;
        return at >= 0 && (!name || content.indexOf(name) !== content.lastIndexOf(name));
      })) {
        add(lineNumber, "download-executed");
      }
      const processCalls = [...text.matchAll(PROCESS_CALLS)];
      for (const call of processCalls) {
        if (call[0].startsWith("spawn")) {
          if (markdown && fence && NON_JS_SPAWN_FENCES.has(fenceLanguage.toLowerCase())) continue;
          const beforeCall = text.slice(Math.max(0, call.index! - 16), call.index!);
          if (NON_JS_SPAWN_RECEIVERS.some((recv) => beforeCall.endsWith(recv))) continue;
        }
        const isPySubprocess = /^(?:subprocess\.|Popen\b)/.test(call[0]);
        if (isPySubprocess) {
          const context = [text, ...lines.slice(index + 1, index + 8)].join("\n");
          const sibling = bundledSiblingPython(context, call.index! + call[0].length);
          if (sibling) {
            result.executedFiles.push(sibling);
            continue;
          }
        }
        // Without a parse, or for os.system and the like, nothing is vouched for.
        const at = factsAt(lineNumber);
        const parsed = at?.facts.calls.get(at.line);
        // A call on this line that the parse did not account for, such as an
        // os.system after a harmless one, is vouched for by nothing.
        add(lineNumber, PROCESS_RULE[parsed && parsed.count === processCalls.length ? parsed.kind : "opaque"]);
      }
      if (aliases.names.some((name) => callsName(text, name)) || aliases.calls.some((call) => callsName(text, call))) {
        add(lineNumber, "process");
      }
      if (importedOsExec && IMPORTED_OS_EXEC_CALL.test(text)) {
        add(lineNumber, "process");
      }
    }
    // Outside the "(" check: `fn = os.__dict__['system']` and
    // `m = sys.modules['os']` have none, and the call comes on a later line.
    if ((text.includes("__") || text.includes("module") || text.includes("vars") || text.includes("getattr")) &&
        (INDIRECT_PROCESS_CALL.test(text) || keptForProcess(text, index))) {
      add(lineNumber, "process");
    }
    if (text.includes(":") && (REMOTE_IMPORT_FROM.test(text) || REMOTE_IMPORT_BARE.test(text))) {
      add(lineNumber, onlyNpmImport(text) ? "fetch-and-run-package" : "remote-import");
    }
  };
  for (let index = 0; index < lines.length; index++) {
    const lineNumber = index + 1;
    const marker = fenceLines.get(index);
    if (marker) {
      inspectProse();
      if (marker.open) { fence = marker.char; fenceLanguage = marker.language; }
      else fence = undefined;
      heredoc = undefined;
      continue;
    }
    let line = lines[index];
    // The shell removes backslash-newline outright, so `ba\` + `sh` is bash.
    // In markdown prose a trailing backslash is a line break between words.
    const join = markdown && !fence ? " " : "";
    // A continuation never swallows a fence line: that would desync the fences.
    while (/\\$/.test(line) && index + 1 < lines.length && !fenceLines.has(index + 1)) line = line.slice(0, -1) + join + lines[++index];
    // A leading # is a comment in code, but a heading in markdown prose, and a
    // heading can still tell the agent to run something. Leading // is a comment
    // only in slash-comment languages, never in shell (where //usr/bin/curl is a path).
    const allowSlashComment = code || extension === "ql" || (markdown && !!fence && SLASH_COMMENT_FENCE.test(fenceLanguage));
    if ((!markdown || fence) && (/^\s*#/.test(line) || (allowSlashComment && /^\s*\/\//.test(line)))) continue;
    if (heredoc) {
      if (line.trim() === heredoc) { heredoc = undefined; continue; }
      // A heredoc body is the interpreter's input: code, not shell commands.
      inspectCommand(line, lineNumber, false, index, false);
      continue;
    }
    // Prose is read as shell only where it contains a command. Fences are read
    // by language: shell fences and script files as shell, text and data
    // fences like prose, other code fences with the code rules only.
    // Text and data fences read like prose. Shell fences and script files are
    // shell. Unlabelled and code-labelled fences get both the shell rules and the
    // code-loading rules, since a label cannot be trusted to hide commands; there
    // an executed target must look like a path, so words are not taken as files.
    const isProse = dataFile || (markdown && (!fence || (fenceLanguage !== "" && TEXT_FENCE.test(fenceLanguage))));
    const shell = !isProse && !code;
    const loose = markdown && !!fence && !SHELL_FENCE.test(fenceLanguage);
    // JSON bodies and HTTP request lines appear in shell fences; neither is a
    // command, and both stay subject to the line-level rules below.
    // A line cannot start with a pipe in shell, so one that does is a table row.
    const trimmedLine = line.trimStart();
    const colonAt = trimmedLine.indexOf(":");
    const colonLabel = colonAt > 0 ? trimmedLine.slice(0, colonAt).toLowerCase() : "";
    const isCodeLabel = CODE_COLON_LABELS.has(colonLabel) || trimmedLine.includes("exec(") || trimmedLine.includes("eval(");
    const data = shell && !isCodeLabel && /^\s*(?:[{}[\],|]|"[^"\n]*"\s*:|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\/|[\w-]+:\s)/.test(line);
    if (shell && !data) {
      line = line.replace(/^\s*(?:\$|>|PS [^>\n]*>)\s+/, "");
      // A quoted argument can span lines, such as a JSON request body.
      let open = openQuote(line);
      if (open) {
        const parts = [line];
        while (open && index + 1 < lines.length && !/^\s*(`{3,}|~{3,})/.test(lines[index + 1])) {
          const next = "\n" + lines[++index];
          parts.push(next);
          open = openQuote(next, open);
        }
        line = parts.join("");
      }
      heredoc = line.match(/<<-?\s*(["']?)([A-Za-z_]\w*)\1/)?.[2];
    }
    const segments = isProse ? proseCommands(line, dataFile) : [line];
    if (isProse && !fence && !dataFile) {
      // Markdown delimiters are not shell substitution, so the line-level rules
      // and the instruction tracker read prose with its code spans unwrapped.
      line = line.replace(/`([^`\n]+)`/g, "$1");
      if (!line.trim()) inspectProse();
      else {
        if (line.includes("://") && SETUP_LINE.test(line) && (line.match(URL_TOKEN) ?? []).some((url) => rawDocument(url) && !isVendorDocs(url))) add(lineNumber, "remote-instructions");
        if (proseLength + line.length > 4096) inspectProse();
        prose.push(line); proseLength += line.length;
      }
    }
    for (const segment of data ? [] : segments) inspectCommand(segment, lineNumber, isProse || loose, index, isProse || shell, code || (loose && fenceLanguage !== ""));
    // The interpreter must receive the download: `| bash` (after the downloader)
    // or `bash <(...)`. A domain like opsy.sh, a pipe into jq or `python -m json.tool`,
    // a Markdown table row (`| bash | curl |`), or a bare prose/regex mention with
    // no target (`curl | bash`, `(curl|bash|sh|wget)`) is not execution.
    // `ba""sh` is bash to the shell: drop empty quote pairs before matching.
    const hasEmptyQuote = line.includes('""') || line.includes("''");
    if (hasEmptyQuote || line.includes("|") || line.includes("<(") || line.includes("$(") || line.includes("`")) {
      const plain = hasEmptyQuote ? line.replace(/(["'])\1/g, "") : line;
      const downloadMatches = [...plain.matchAll(DOWNLOADER_WORD)];
      if (downloadMatches.length > 0) {
        const pipeToShell = downloadMatches.some((downloadMatch) => {
          const afterDownload = plain.slice(downloadMatch.index! + downloadMatch[0].length);
          const pipedMatch = PIPE_TO_INTERPRETER.exec(afterDownload);
          if (!pipedMatch) return false;
          const pipedAfter = afterDownload.slice(pipedMatch.index);
          const onlyJsonTool = /^\|\s*(?:[\w.~/-]*\/)?python\d*(?:\.\d+)?\s+-m\s+json\.tool\b/i.test(pipedAfter) &&
            !PIPE_TO_INTERPRETER.test(pipedAfter.slice(pipedMatch[0].length));
          if (onlyJsonTool) return false;
          const between = afterDownload.slice(0, pipedMatch.index);
          const escapedRegexPipe = !HTTP_URL.test(plain) && between.endsWith("\\");
          const bareMention = escapedRegexPipe || (!/\bxargs\b/i.test(plain) &&
            !HTTP_URL.test(plain) &&
            /^[\s.\\]*(?:\|\s*(?:curl|wget|iwr|irm)\b[\s.\\]*)*$/i.test(between) &&
            (isProse || /\([^)]*\b(?:curl|wget)\|(?:ba|da|z|k)?sh\b/i.test(plain)));
          return !bareMention;
        });
        if (pipeToShell || INTERPRETER_SUBSTITUTION.test(plain) ||
            INTERPRETER_COMMAND_SUBSTITUTION.test(plain)) {
          // A vendor's own one-line installer, from an exact trusted host, is
          // reviewable. Any other host, or a mix, stays a block.
          if (onlyTrustedInstallers(line)) add(lineNumber, "trusted-installer");
          else add(lineNumber, "pipe-to-shell");
        }
      }
    }
    if (line.includes("://") && HTTP_URL.test(line)) {
      // Strip URLs so "/releases/download/" or ".run" inside a URL never matches verbs.
      // Invoking a subcommand named "fetch"/"download" ("run fetch") or noun phrases
      // like "source code" / "the source of truth" is not downloading and then running.
      const noUrls = stripHttpUrls(line);
      let rest = noUrls;
      for (const phrase of [...NON_EXEC_SOURCE_PHRASES, "run fetch", "run download", "execute fetch"]) {
        if (rest.toLowerCase().includes(phrase)) {
          let rebuilt = "", p = 0;
          const curLow = rest.toLowerCase();
          for (let at = curLow.indexOf(phrase, p); at >= 0; at = curLow.indexOf(phrase, p)) {
            rebuilt += rest.slice(p, at);
            p = at + phrase.length;
          }
          rest = rebuilt + rest.slice(p);
        }
      }
      if (DOWNLOAD_VERB.test(noUrls) && EXEC_VERB.test(rest)) add(lineNumber, "download-and-run");
    }
  }
  inspectProse();
  return result;
}

// Every module-level regex, for the catastrophic-backtracking test
// (apps/api/test/regex-safety.test.ts).
export const REGEXES: Record<string, RegExp> = {
  INTERPRETERS,
  SOURCE_ENV,
  DATA_EXTENSION,
  INSTALLER_EXTENSION,
  PIPE_TO_INTERPRETER,
  INTERPRETER_SUBSTITUTION,
  INTERPRETER_COMMAND_SUBSTITUTION,
  SHELL_FENCE,
  SLASH_COMMENT_FENCE,
  TEXT_FENCE,
  COMPLETION_EXCLUDED,
  REMOTE,
  SOURCE_FLAG,
  SOURCE_FLAG_EQ,
  LOOPBACK,
  PROSE_COMMAND,
  IMPERATIVE,
  NETWORK_READ,
  INSTRUCTION_USE,
  CALLS_LENIENT,
  CALLS_STRICT,
  URLRETRIEVE_CALL,
  PROCESS_CALLS,
  IMPORTED_OS_EXEC_CALL,
  INDIRECT_PROCESS_CALL,
  KEPT_BY_NAME,
  EXEC_ATTR_ONLY,
  CODE_STRING,
  LINE_COMMENT,
  NOT_A_USE_AFTER,
  NOT_A_USE_BEFORE,
  REMOTE_IMPORT_FROM,
  REMOTE_IMPORT_BARE,
  DOWNLOADER_WORD,
  DOWNLOAD_VERB,
  EXEC_VERB,
  HTTP_URL,
  URL_TOKEN,
  RAW_HOST,
  CODE_HOST,
  RAW_PATH,
  TEXT_FILE,
  NOT_INSTRUCTIONS,
  SETUP_LINE,
  BARE_RELATIVE,
  BEFORE_PATH_NOUN,
  AFTER_PATH_NOUN,
  RUN_VERB,
};
