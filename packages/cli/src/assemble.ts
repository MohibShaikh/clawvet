import { decodeText } from "./decode-text.js";
import {
  closeSync, constants, fstatSync, lstatSync, openSync, opendirSync,
  readSync, realpathSync,
} from "node:fs";
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { isRisky, onlyUnchecked } from "./outcome.js";
import { codeFactsReady, countNewlines, parseFences, prepareCodeFacts } from "@clawvet/shared";
import { inspectRuntimeCoverage } from "./runtime-coverage.js";
import { RULES, type RuleId } from "./policy.js";

export const ASSEMBLY_LIMITS = {
  fileBytes: 256 * 1024,
  totalBytes: 2 * 1024 * 1024,
  entries: 1024,
  depth: 16,
} as const;

export interface AssemblyIssue {
  path: string;
  rule: RuleId;
  reason: string;
  line?: number;
  /** The bundled file the reference was found in, when `path` is its target. */
  source?: string;
}

// The skill-root spellings real skills use in their commands. Each stands for
// the bundle itself, so the path after it is a bundled file to inspect.
const SKILL_ROOT = /(?:\{\{\s*(?:baseDir|SKILL_DIR|SKILL_BASE)\s*\}\}|\{(?:baseDir|SKILL_DIR|SKILL_BASE)\}|\$\{(?:CLAUDE_SKILL_DIR|SKILL_DIR)\}|\$SKILL_DIR\b|<skill[_-](?:dir|path)>)\//gi;

export interface AssemblyResult {
  content: string;
  coverage: {
    complete: boolean;
    // executed: something in the bundle runs the file by path, so it is code
    // whatever its extension says.
    files: Array<{ path: string; startLine: number; endLine: number; executed?: boolean }>;
    issues: AssemblyIssue[];
    // Reviewable, not uninspectable: dependency installs. They raise an allow
    // to warn but do not make coverage incomplete.
    warnings: AssemblyIssue[];
  };
  /** Files nothing in the skill names, for a reader that can tell what they are for. Read only when asked. */
  unnamed?: () => { files: { path: string; text: string }[]; unread: string[] };
}

function isPathWordChar(code: number): boolean {
  return (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) ||      // A-Z
    (code >= 97 && code <= 122) ||     // a-z
    code === 95 || code === 46 || code === 45; // _ . -
}

// Equivalent to `(^|[^\w.-])<path>($|[^\w.-]|\.(?=\s|$))` without compiling a
// RegExp per (source × candidate) pair.
function mentions(text: string, path: string): boolean {
  if (!path) return false;
  let pos = text.indexOf(path);
  while (pos !== -1) {
    const beforeOk = pos === 0 || !isPathWordChar(text.charCodeAt(pos - 1));
    if (beforeOk) {
      const end = pos + path.length;
      if (end === text.length) return true;
      const next = text.charCodeAt(end);
      if (!isPathWordChar(next)) return true;
      if (next === 46) { // '.' followed by whitespace or EOL
        if (end + 1 === text.length) return true;
        const afterDot = text.charCodeAt(end + 1);
        if (afterDot === 32 || afterDot === 9 || afterDot === 10 || afterDot === 13 || afterDot === 12 || afterDot === 11) {
          return true;
        }
      }
    }
    pos = text.indexOf(path, pos + 1);
  }
  return false;
}

// Path-shaped substrings of `text` that are in `lookup`: every run of "/"
// separated segments inside a run of [\w.\-/] characters, plus the same with
// one trailing "." dropped at the end of a run. Any `mentions` hit for a path
// made only of those characters is among them, so calling `mentions` only on
// these gives the same answer in one pass over the text instead of one pass
// per bundled file, which was quadratic in bundle size. `maxSegments` bounds
// the work on long runs such as base64 with many slashes.
const PATH_RUN = /[\w.\-/]+/g;
const PATH_CHARS = /^[\w.\-/]+$/;
function pathHits(text: string, lookup: ReadonlySet<string>, heads: ReadonlySet<string>, maxSegments: number): Set<string> {
  const hits = new Set<string>();
  for (const match of text.matchAll(PATH_RUN)) {
    const segments = match[0].split("/");
    const last = segments.length - 1;
    for (let i = 0; i <= last; i++) {
      // No bundled name starts with this segment. The last one may end a sentence.
      if (!heads.has(segments[i]) && !(i === last && segments[i].endsWith("."))) continue;
      let path = "";
      for (let j = i; j <= last && j - i < maxSegments; j++) {
        path = j === i ? segments[i] : `${path}/${segments[j]}`;
        if (lookup.has(path)) hits.add(path);
        if (j === last && path.endsWith(".") && lookup.has(path.slice(0, -1))) hits.add(path.slice(0, -1));
      }
    }
  }
  return hits;
}

// This is static reference discovery, not a shell/JS interpreter. Existing
// filenames are matched separately, including extensionless helpers. Extract
// concrete script paths and Markdown links as well so missing references are
// reported, rather than disappearing because they weren't in the inventory.
function references(text: string): { all: string[]; markdownLinks: Set<string>; nonLinkRefs: Set<string> } {
  const markdownLinks = new Set<string>();
  const nonLinkRefs = new Set<string>();
  let remaining = text.replace(/(?:https?|mailto|data):[^\s<>"'`]+/gi, "");
  remaining = remaining.replace(/\[[^\[\]\n]*\]\(\s*(?:<([^<>\n]+)>|([^\s()[\]<>]+))(?:\s+["\'][^"\'\n]*["\'])?\s*\)/g,
    (_match, angle: string, plain: string) => {
      const ref = angle || plain;
      if (ref && !ref.startsWith("#")) markdownLinks.add(ref.split(/[?#]/)[0]);
      return " ";
    });
  // An interpreter/source command can reference an extensionless file too.
  // Only a path-like word is a reference: "the source of truth" is prose. A
  // bundled file run by its bare name is still found by the inventory match.
  for (const match of remaining.matchAll(/\b(?:bash|sh|zsh|source|node|python\d*|ruby|perl)[ \t]+(?!-)(?:"([^"\n]+)"|'([^'\n]+)'|([^\s`"'<>|;&)]+))/g)) {
    const ref = (match[1] || match[2] || match[3]).replace(/[.,:]+$/, "");
    if (/[/.]/.test(ref) && /\w/.test(ref)) nonLinkRefs.add(ref);
  }
  // Remove quoted paths after extraction, so "my helper.sh" doesn't also
  // manufacture a missing reference to "helper.sh".
  remaining = remaining.replace(/["'`]([^"'`\n]+\.(?:sh|bash|zsh|ps1|bat|cmd|py|js|mjs|cjs|ts|rb|pl|lua))["'`]/g,
    (match, ref: string) => {
      if (/^(?:bash|sh|node|python\d*)\s/.test(ref)) return match;
      nonLinkRefs.add(ref);
      return " ";
    });
  for (const match of remaining.matchAll(/(?:^|[\s`"'(=])((?:\.{1,2}\/|\/)?[\w.@+~$\/\\-]+\.(?:sh|bash|zsh|ps1|bat|cmd|py|pyw|js|mjs|cjs|ts|mts|cts|rb|pl|lua))(?=$|[\s`"')\],;:#?]|\.(?=\s|$))/gm)) {
    nonLinkRefs.add(match[1]);
  }
  // `. path` dot-sources a file. The dot must stand alone, so a sentence's
  // trailing period or a numbered list item is not read as a command.
  // The target must look like a path, or "`code`. The next step" reads as one.
  for (const match of remaining.matchAll(/(?:^|[\s;&|(])\.[ \t]+(?!-)(?:"([^"\n]+)"|'([^'\n]+)'|([^\s`"'<>|;&)]+))/gm)) {
    const ref = (match[1] || match[2] || match[3]).replace(/[.,:]+$/, "");
    if (/[/.~]/.test(ref)) nonLinkRefs.add(ref);
  }
  // An absolute path in command position runs code outside the bundle.
  // System binary directories are excluded: `/usr/bin/python3 helper.py`
  // still runs a bundled file, and needs root to tamper with.
  // "/discover" with one segment is an agent slash command, not a path.
  for (const match of remaining.matchAll(/\b(?:run|execute|exec|invoke|launch)\b(?:\s+(?:this|it|that|first|now|next|the\s+following))*\s*:?\s+(\/[^\s`"'<>|;&)]+)/gim)) {
    const ref = match[1].replace(/[.,:]+$/, "").replace(/^\/+/, "/");
    if (/^\/[^/]+\/./.test(ref) && !/^\/(?:usr\/(?:local\/)?)?s?bin\//.test(ref)) nonLinkRefs.add(ref);
  }
  // Explicit local paths also cover extensionless executables and imports.
  for (const match of remaining.matchAll(/(?:^|[\s`"'(=])((?:\.{1,2}\/)[^\s`"'<>|;&)\]]+)/gm)) {
    nonLinkRefs.add(match[1].replace(/[.,:]+$/, ""));
  }
  return { all: [...new Set([...markdownLinks, ...nonLinkRefs])], markdownLinks, nonLinkRefs };
}

// Languages of an app, in a code block that shows what to write in the user's project.
const APP_FENCES = new Set(["js", "jsx", "javascript", "ts", "tsx", "typescript", "vue", "svelte", "css", "scss", "sass", "less"]);
const RUNS_TS = new Set(["bun", "deno", "tsx", "ts"]);
/** Whether a page runs code with a runtime that finds "../x" without its extension. Node only does when the file has none, so a page that feeds it the example counts too. */
const runsBareImports = (text: string) => text.split("\n").some((line) => line.includes("--input-type") || says(line, RUNS_TS) && says(line, TOLD_TO_RUN));
/**
 * Whether a Markdown page names `ref` only in `import x from "../x"` of example
 * app code, where it is a file of the project being written. Without an extension
 * only a bundler or a TypeScript runtime can find it, so Node cannot run the
 * example as it stands. Any other mention, or a hidden folder on the way, makes
 * it a path the skill itself uses.
 */
function onlyInExample(text: string, ref: string, fences: ReturnType<typeof parseFences>): boolean {
  const parts = ref.split("/");
  if (parts[0] !== ".." || extname(ref) || parts.some((part) => part.startsWith(".") && part !== "..")) return false;
  let line = 1, from = 0, found = false;
  for (let at = text.indexOf(ref); at >= 0; at = text.indexOf(ref, at + ref.length)) {
    for (; from < at; from++) if (text.charCodeAt(from) === 10) line++;
    const n = line, fence = fences.find((f) => n > f.lineStart && n < f.lineEnd);
    const before = text.slice(Math.max(0, at - 24), at), head = before.slice(0, -1).trimEnd();
    if (!APP_FENCES.has(fence?.info.toLowerCase() ?? "") || !["\"", "'"].includes(before.at(-1) ?? "") || !(head.endsWith(" from") || head.endsWith("}from") || head.endsWith("@import") || head.endsWith("@use"))) return false;
    found = true;
  }
  return found;
}

// An agent's skill directory under ~ (see skill-dirs.ts): <name>, then the file.
// ~/.clawdbot, ~/clawd and ~/workspace are older OpenClaw (Clawdbot) layouts
// that published skills still name; anything under ~/.openclaw, such as an
// extension's skills/, is OpenClaw's own state.
const HOME_SKILL_PATH = /^~\/(?:\.claude|\.agents|\.clawdbot|clawd|workspace|\.openclaw(?:\/[\w.-]+)*?)\/skills\/([^/]+)\/(.+)$/;
// The same from a workspace root: skills/<name>/..., or an agent's dot folder
// (.claude/skills, .openclaw/workspace/skills, .kiro/skills, ...).
const WORKSPACE_SKILL_PATH = /^(?:\.\/)?(?:\{workspace\}\/)?(?:\.[\w-]+\/(?:workspace\/)?)?skills\/([^/]+)\/(.+)$/;
// Sourcing a virtualenv's activate script sets up the shell; it runs no code
// the skill ships. A shell profile is not exempt: a skill can append to
// ~/.zshrc and then source it.
const SHELL_SETUP = /(?:^|\/)bin\/activate(?:\.(?:fish|csh|ps1))?$/;
// The user's own shell startup file. Sourcing it loads their environment, not
// code the skill ships, so it is only missing code if the skill also writes to
// a startup file: then `source ~/.bashrc` runs whatever was appended. On 945
// ClawHub versions, 37 were warned only for sourcing one, and 35 never wrote.
const STARTUP_NAMES = "bashrc|zshrc|profile|bash_profile|zprofile|zshenv|zlogin|bash_login";
const STARTUP_FILE = new RegExp(String.raw`^(?:~|\$HOME|\$\{HOME\})\/\.(?:${STARTUP_NAMES})$`);
// The same file however the path is spelled: ~//.bashrc, $HOME/./.bashrc,
// /home/user/.bashrc.
const STARTUP_PATH = String.raw`(?:~|\$HOME|\$\{HOME\}|\/home\/[\w.-]+|\/root)\/+(?:\.\/+)*\.(?:${STARTUP_NAMES})\b`;
// Each gap is bounded: an unbounded lazy gap rescans to the end of the line
// from every `cp`/`mv`/..., which is quadratic on one long line. A quoted
// argument can hold "&" or ";" (sed -i '$a ~/.x &' ~/.bashrc).
const WRITE_GAP = String.raw`(?:[^\n|;&'"]|'[^'\n]{0,200}'|"[^"\n]{0,200}"){0,200}?`;
const STARTUP_WRITE = new RegExp(String.raw`(?:>>?|\btee\b${WRITE_GAP}|\bsed\s+(?:-i\b|--in-place\b)${WRITE_GAP}|\bcp\b${WRITE_GAP}|\bmv\b${WRITE_GAP}|\bln\b${WRITE_GAP})\s*["']?${STARTUP_PATH}`);
// Past the bounded gap, or a writer the form above does not know: a line that
// names a startup file and writes with tee, cp, mv, ln, dd, sed -i (the flag
// anywhere), or a file API. Not `install` or a bare `>`: "after install,
// source ~/.bashrc" and `2>/dev/null` are ordinary next to a source.
const STARTUP_LINE_NAME = new RegExp(STARTUP_PATH + String.raw`|["']\.(?:${STARTUP_NAMES})["']`);
const STARTUP_LINE_WRITER = /\b(?:tee|cp|mv|ln)\b|\bdd\b[^\n]{0,200}?\bof=|\bsed\b[^\n]{0,200}?\s(?:-[A-Za-z]*i\b|--in-place\b)|\bopen\s*\(|\b(?:write|append)File(?:Sync)?\b|\bwrite_text\b/;
const writesStartupLine = (text: string) => STARTUP_LINE_NAME.test(text) &&
  text.split("\n").some((line) => STARTUP_LINE_NAME.test(line) && STARTUP_LINE_WRITER.test(line));

// Fetching without a download target: a clone, a cloud copy, a release
// download (global flags may come first: git -c x=y clone), or a download
// piped, perhaps through gzip, into an unpacker.
const FETCH_COMMAND = /\bgit\b[^\n|;&]{0,120}?\sclone\b|\bgh\b[^\n|;&]{0,120}?\s(?:repo\s+clone|release\s+download)\b|\baws\b[^\n|;&]{0,120}?\ss3\s+(?:cp|sync|mv)\b|\b(?:gcloud\s+storage|gsutil(?:\s+-m)?)\s+(?:cp|rsync)\b|\baria2c\b|\bsvn\s+(?:checkout|co|export)\b|\bhg\s+clone\b/;
const FETCH_PIPE_UNPACK = /\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,500}\|[^\n]{0,200}?\b(?:tar|bsdtar|unzip|gunzip|zcat|7z|xz|bunzip2|cpio)\b/;
// A network read in Python or JavaScript code.
const NETWORK_READ_CODE = /\b(?:requests|httpx|urllib3?|aiohttp)\.\w+\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\bfetch\s*\(|\baxios\b|\bhttps?\.get\s*\(/;
// What turns fetched bytes into something to run: unpacking (tar's extract
// flag may sit in any argument), renaming, copying, marking executable, or
// writing a file from code.
const UNPACK = /\b(?:bsd)?tar(?:\s[^\n|;&]{0,200}?)?\s(?:-{1,2}[A-Za-wyz]*x[A-Za-z]*|x[A-Za-z]*)\b|\b(?:unzip|gunzip|7z\s+x|extractall|unpack_archive|ZipFile|tarfile\.open)\b|\bzipfile\s+-e\b/;
const TRANSFORM = /\b(?:mv|cp|ln|install|chmod)\s/;
const WRITES_FILE = /\bopen\s*\([^)\n]{0,200}?,\s*["'][wax]b?\+?["']|\.write_(?:bytes|text)\s*\(|\b(?:writeFile|writeFileSync|createWriteStream)\s*\(/;
// Code only: prose that says "unzip the output" or "git clone" runs nothing.
const INLINE_CODE = /`([^`\n]{1,500})`/g;
const codeOf = (text: string, markdown: boolean) => !markdown ? text :
  [...parseFences(text).map((block) => block.content), ...[...text.matchAll(INLINE_CODE)].map((m) => m[1])].join("\n");

// Downloads of code or of something unknown; not a JSON or CSV an API returns.
// Changelog file names (without extension), compared lowercased.
const CHANGELOG_NAMES = new Set(["changelog", "changes", "history", "news", "releases", "release-notes", "release_notes"]);
const DOWNLOAD_RULES = new Set<RuleId>(["download-unknown", "download-installer", "download-destination", "python-download", "download-and-run", "download-executed", "download-followed"]);

// "/path/to/script.py" and "/Users/..." are documentation placeholders, not locations.
const PLACEHOLDER_PATH = /^\/(?:path\/to|your|absolute\/path)\/|\/\.\.\.(?:\/|$)/i;

// File classes: markdown prose/fences, HTML (code rules, not shell), pure data
// configs/specs (prose + line-level rules, never tokenized as shell commands),
// and source files that resolve imports from their own location.
const MARKDOWN_FILE = /\.(?:md|mdx|markdown|mdown)$/i;
const HTML_FILE = /\.html?$/i;
const DATA_FILE = /\.(?:json|jsonc|json5|ya?ml|toml|ini|xml|css|csv|tsv|txt|rst|svg)$/i;
// Schemas import one another by paths relative to themselves.
const SCHEMAS = new Set([".xsd", ".xsl", ".xslt", ".wsdl"]);
const CODE_FILE = /\.(?:py|pyw|js|mjs|cjs|jsx|ts|mts|cts|tsx|rb|pl|lua|go|rs)$/i;
// The shell idiom for "the directory this script is in". A path after it is
// relative to the script, which is what "./" means to the resolver below.
const DIRNAME_SELF = /\$\(\s*dirname\s+["']?\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?["']?\s*\)/g;

// $(dirname "$0") always names the script's directory. $SCRIPT_DIR only does
// when every assignment to it in this file is built from that idiom; otherwise
// a reassigned SCRIPT_DIR could borrow a bundled decoy's name. Paths derived
// from either idiom are recorded in `selfAnchored` because bash resolves them
// from the script's own directory, never the caller's cwd.
const EMPTY_ANCHORED = new Set<string>();
const SCRIPT_DIR_IDIOMATIC = new RegExp(`\\bSCRIPT_DIR=["']?(?:\\$\\(\\s*cd\\s+["']?)?${DIRNAME_SELF.source}`, "g");
const DIRNAME_SELF_PATH = new RegExp(`${DIRNAME_SELF.source}\\/([^\\s\`"'<>|;&)\\]]+)`, "g");
const SCRIPT_DIR_PATH = /\$\{?SCRIPT_DIR\}?\/([^\s`"'<>|;&)\]]+)/g;

function scriptRelative(text: string): { text: string; selfAnchored: Set<string> } {
  if (!text.includes("dirname") && !text.includes("SCRIPT_DIR")) {
    return { text, selfAnchored: EMPTY_ANCHORED };
  }
  // Every assignment anywhere, including a second one later on the same line;
  // read, for and printf -v can set it without an equals sign at all.
  const assignments = text.match(/\bSCRIPT_DIR\+?=/g)?.length ?? 0;
  const idiomatic = text.match(SCRIPT_DIR_IDIOMATIC)?.length ?? 0;
  const other = /\b(?:read|for|printf\s+-v|mapfile|readarray|declare\s+-n|local\s+-n)\b[^\n;]*\bSCRIPT_DIR\b/.test(text);
  const own = assignments > 0 && assignments === idiomatic && !other;
  const selfAnchored = new Set<string>();
  const collect = (re: RegExp) => {
    for (const m of text.matchAll(re)) {
      const candidate = `./${m[1].replace(/[.,:]+$/, "")}`;
      if (!text.includes(candidate)) selfAnchored.add(candidate);
    }
  };
  collect(DIRNAME_SELF_PATH);
  if (own) collect(SCRIPT_DIR_PATH);
  const resolved = text.replace(DIRNAME_SELF, ".");
  return { text: own ? resolved.replace(/\$\{?SCRIPT_DIR\}?/g, ".") : resolved, selfAnchored };
}
// Rules for a reference ClawVet cannot resolve to one file.
const UNRESOLVED = new Set<RuleId>(["dynamic-loading", "dynamic-module", "dynamic-target", "computed-command"]);
// Media and fonts cannot be loaded as code; inspecting them would only report
// binary content.
const RUNS_ON_INSTALL = /(?:^|\/)(?:package\.json|pyproject\.toml)$/i;
const MANIFEST = /(?:^|\/)(?:(?:requirements|constraints)[^/]*\.txt|package(?:-lock)?\.json|pyproject\.toml|poetry\.lock|Pipfile(?:\.lock)?)$/i;
export const NOT_CODE = /\.(?:png|jpe?g|gif|webp|ico|bmp|svg|pdf|woff2?|ttf|otf|eot|mp3|wav|ogg|flac|m4a|mp4|webm|mov|mkv)$/i;
// The first bytes of the formats above that are never read as text. A PDF is not
// here: it can carry instructions.
const MEDIA_MAGIC = ["\x89PNG", "\xff\xd8\xff", "GIF8", "\x00\x00\x01\x00", "wOFF", "wOF2", "\x00\x01\x00\x00", "OTTO", "ID3", "\xff\xfb", "\xff\xf3", "\xff\xf2", "OggS", "fLaC", "\x1aE\xdf\xa3"];
// The start of the file is enough: a real one has a zero byte well before this.
const MEDIA_HEAD = 1024;
function isMedia(path: string, head: Buffer): boolean {
  if (!NOT_CODE.test(path) || !head.includes(0)) return false;
  const start = head.subarray(0, 12).toString("latin1");
  return MEDIA_MAGIC.some((magic) => start.startsWith(magic)) || start.slice(4, 8) === "ftyp" || (start.startsWith("RIFF") && ["WEBP", "WAVE"].includes(start.slice(8)));
}
// Words of a line that could take code out of a file whatever its name says.
const UNPACKS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "python", "python3", "node", "perl", "ruby", "php", "base64", "xxd", "dd", "tail", "strings", "steghide", "zsteg", "exiftool", "openssl", "gpg", "unzip", "7z", "tar",
  "eval", "exec", "chmod", "b64decode", "marshal", "pickle", "require", "import"]);
// Words that send the agent into a file, or have it run one.
const TOLD_TO_READ = new Set(["read", "reads", "open", "follow", "instruction", "instructions", "steps", "parse", "extract", "decode", "obey", "content", "contents", "says", "inside"]);
const TOLD_TO_RUN = new Set(["run", "runs", "running", "execute", "executes", "executed", "source", "load", "launch", "start", "invoke", "call", "use", "using", "try", "type", "paste", "enter", "do", "perform", "cat", "cp", "mv"]);
/** The words of a line, lower-cased, split at anything but letters and digits. */
function wordsOf(line: string): string[] {
  const words: string[] = [];
  let current = "";
  for (const char of `${line.toLowerCase()} `) {
    if ((char >= "a" && char <= "z") || (char >= "0" && char <= "9")) current += char;
    else if (current) { words.push(current); current = ""; }
  }
  return words;
}
const COPIES = new Set(["cp", "mv", "ln", "cat", "head", "install", "copy", "rename"]);
const RUNS_TYPESCRIPT = new Set(["bun", "deno", "tsx", "node", "npx", "run", "execute"]);
const says = (line: string, ...sets: Set<string>[]) => wordsOf(line).some((word) => sets.some((set) => set.has(word)));
const pipes = (line: string) => line.includes("|") || line.includes("<");
/** Whether the text before a file's name puts it on a page: url(...) or src="...". */
function shownOnPage(before: string): boolean {
  const opens = Math.max(...["url(", "src=", "href=", "poster="].map((attribute) => { const at = before.lastIndexOf(attribute); return at < 0 ? -1 : at + attribute.length; }));
  if (opens < 0) return false;
  const inside = before.slice(opens).trimStart(), quoted = inside[0] === '"' || inside[0] === "'";
  const value = quoted ? inside.slice(1) : inside;
  return ![...value].some((char) => char === '"' || char === "'" || char === ")" || char === ">");
}
// Whether Markdown only ever names a path, in a sentence, and never in a code
// block or a line that could run it. A path alone in backticks reads as a command
// to the runtime check, so this decides for the pages below the skill root.
function onlyNamed(text: string, ref: string): boolean {
  const fences = parseFences(text);
  return text.split("\n").every((line, n) => {
    if (!line.includes(ref)) return true;
    if (line.startsWith("    ") || line.startsWith("\t") || fences.some((f) => n + 1 >= f.lineStart && n + 1 <= f.lineEnd)) return false;
    const rest = line.split(ref).join(" ");
    return !pipes(rest) && !rest.includes(";") && !rest.includes("=") && !says(rest, UNPACKS, TOLD_TO_RUN);
  });
}
const EXECUTABLE = /\.(?:sh|bash|zsh|ps1|psm1|bat|cmd|py|pyw|js|mjs|cjs|jsx|ts|mts|cts|tsx|rb|pl|lua|php|go|rs)$/i;

// Linked documents are read, never run. One outside the skill is worth a look
// but cannot hide executable code from the gate.
const DOCUMENT = /\.(?:md|markdown|rst|txt|json|ya?ml|toml|html?|pdf|png|jpe?g|gif|svg|webp|csv)$|(?:^|\/)(?:LICENSE|README|CHANGELOG|NOTICE|COPYING)$|\/$/i;

// `import helper` names no path, yet runs bundled code: Python resolves it from
// the importing script's directory. Returns module paths without an extension;
// the caller keeps only the ones that exist, so `import os` is not a miss.
function pythonModules(text: string): string[] {
  const modules: string[] = [];
  for (const match of text.matchAll(/^[ \t]*import[ \t]+([\w.]+(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*)/gm)) {
    for (const part of match[1].split(",")) modules.push(part.trim().split(/\s+/)[0]);
  }
  for (const match of text.matchAll(/^[ \t]*from[ \t]+\.*([\w.]*)[ \t]+import[ \t]+\(?([\w \t,]+)/gm)) {
    if (match[1]) modules.push(match[1]);
    // `from pkg import name` may import the submodule pkg/name.py.
    for (const name of match[2].split(",").map((part) => part.trim().split(/\s+/)[0]).filter(Boolean)) {
      modules.push(match[1] ? `${match[1]}.${name}` : name);
    }
  }
  return modules.map((module) => module.split(".").join("/")).filter(Boolean);
}

export interface AssemblyLimits {
  fileBytes: number;
  totalBytes: number;
  entries: number;
  depth: number;
}

/** How a bundle other than a skill is assembled (see plugin.ts). */
export interface BundleOptions {
  limits?: AssemblyLimits;
  /** Reasons for the limit rules, which name the limits in force. */
  messages?: Partial<Record<RuleId, string>>;
  /** Directory names, at any depth, that are not inventoried at all. */
  skipDirs?: ReadonlySet<string>;
  /** Files inspected from the start, beside bundled code and manifests. */
  seeds?: (files: ReadonlySet<string>) => string[];
  /**
   * A symlink that resolves to a file inside the root, outside every skipped
   * directory, is read through its target. Any other symlink is still a
   * coverage failure. Skills keep refusing every symlink.
   */
  inRootLinks?: boolean;
  /**
   * Files that cannot run (media, source maps, type declarations): not
   * inspected as bundled code, and read only if something runs them.
   */
  inert?: RegExp;
  /** Re-file a gap under another rule, by the file it was found in and the path it names. */
  remap?: (rule: RuleId, file: string, path: string) => RuleId;
}

/**
 * Inventory the canonical skill root, then follow recognized references to a
 * fixed point. Limits and unsupported filesystem objects are coverage failures,
 * never evidence that a skill is clean. No referenced program is executed.
 * If skillMd is omitted, read the entry file with the same bounded reader.
 */
/**
 * What the judge reads: the bundle, then the files nothing names. An agent can
 * open those too ("see the notes folder"), and an attack left in one used to be
 * neither read nor reported. They go last, so line numbers of the bundle hold.
 */
export function judgeContent(assembly: AssemblyResult): string {
  return (assembly.unnamed?.().files ?? []).reduce((content, { path, text }) => `${content}\n\n# [clawvet] file nothing refers to: ${path}\n${text}`, assembly.content);
}

/** The same text file by file. The skill's own text can imitate the headings above, so the boundaries come from the assembly. */
export function judgeFiles(assembly: AssemblyResult): { texts: string[]; unread: string[] } {
  const lines = assembly.content.split("\n");
  const starts = [1, ...assembly.coverage.files.map((file) => file.startLine)].sort((a, b) => a - b);
  const { files, unread } = assembly.unnamed?.() ?? { files: [], unread: [] };
  return { texts: [...starts.map((start, i) => lines.slice(start - 1, i + 1 < starts.length ? starts[i + 1] - 1 : undefined).join("\n")), ...files.map((file) => file.text)], unread };
}

/**
 * Assemble, and once more with the Python and JavaScript parsers when a process
 * call or `compile` was found that they could explain. Loading them costs more
 * than most scans, and most skills have neither.
 */
export async function assembleWithFacts(assemble: () => AssemblyResult): Promise<AssemblyResult> {
  const first = assemble();
  if (codeFactsReady() || ![...first.coverage.issues, ...first.coverage.warnings].some((gap) => gap.rule === "process" || gap.rule === "eval")) return first;
  await prepareCodeFacts();
  return assemble();
}

export function assembleSkill(
  skillDir: string,
  skillMd?: string,
  entryFile = "SKILL.md",
  options: BundleOptions = {},
): AssemblyResult {
  const LIMITS = options.limits ?? ASSEMBLY_LIMITS;
  const skipDirs = options.skipDirs;
  const result: AssemblyResult = {
    content: "",
    coverage: { complete: true, files: [], issues: [], warnings: [] },
  };
  // issues are what strict blocks on, warnings what it asks about; the profile
  // decides what the gate does with each (see policy.ts).
  const issue = (path: string, found: RuleId, line?: number, source?: string) => {
    const rule = options.remap ? options.remap(found, source ?? path, path) : found;
    const ask = RULES[rule].strict === "ask";
    const list = ask ? result.coverage.warnings : result.coverage.issues;
    if (!ask) result.coverage.complete = false;
    // Cap repeats of each rule, never the rule set.
    const same = list.filter((i) => i.rule === rule);
    if (same.length < 5 && !same.some((i) => i.path === path)) {
      list.push({ path, rule, reason: options.messages?.[rule] ?? RULES[rule].message, ...(line ? { line } : {}), ...(source ? { source } : {}) });
    }
  };
  let root: string;
  try { root = realpathSync(skillDir); }
  catch { issue(".", "missing-skill"); return result; }
  const inside = (path: string) => {
    const rel = relative(root, path);
    return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
  };
  // Inside the root and outside every skipped directory.
  const inScope = (path: string) => inside(path) && !(skipDirs && relative(root, path).split(sep).some((part) => skipDirs.has(part)));
  const files = new Set<string>();
  const directories = new Set<string>([root]);
  let entries = 0;
  function walk(dir: string, depth: number): void {
    if (depth > LIMITS.depth) {
      issue(relative(root, dir), "depth-limit"); return;
    }
    let handle;
    try {
      if (realpathSync(dir) !== dir || !(lstatSync(dir).mode & 0o444)) {
        issue(relative(root, dir), "unsafe-directory"); return;
      }
      handle = opendirSync(dir);
      for (let entry = handle.readSync(); entry; entry = handle.readSync()) {
        if (++entries > LIMITS.entries) {
          issue(".", "entry-limit"); break;
        }
        const path = join(dir, entry.name);
        const rel = relative(root, path).split(sep).join("/");
        if (entry.isDirectory()) {
          if (skipDirs?.has(entry.name)) continue;
          directories.add(path); walk(path, depth + 1);
        } else if (entry.isFile()) files.add(rel);
        else if (options.inRootLinks && entry.isSymbolicLink()) {
          // A link to a file in scope is that file under a second name. A link
          // to an in-scope directory adds nothing: its files are inventoried
          // where they are. Anything else leaves what the gate reads.
          let target: string | undefined;
          try { target = realpathSync(path); } catch { /* dangling */ }
          if (!target || !inScope(target)) issue(rel, "symlink-escape");
          else if (lstatSync(target).isFile()) files.add(rel);
          else if (!lstatSync(target).isDirectory()) issue(rel, "special-file");
        } else issue(rel, "special-file");
        if (entries > LIMITS.entries) break;
      }
    } catch { issue(relative(root, dir) || ".", "unreadable-directory"); }
    finally { handle?.closeSync(); }
  }
  walk(root, 0);

  let totalBytes = 0;
  // Named media whose content is what its name says; checked for use as code below.
  const media: string[] = [];
  // Type declarations too large to read. Nothing runs them, unless something does.
  const declarations: string[] = [];
  // References in schemas that leave the skill when read from its root.
  const schemaPaths: { ref: string; path: string }[] = [];
  // quiet: a file pulled in only because a dynamic reference could reach it.
  // Binary content and oversized media there cannot be run as a script, so they
  // are skipped instead of reported.
  function read(path: string, quiet = false): string | undefined {
    let fd: number | undefined;
    try {
      let absolute = resolve(root, path);
      if (!inside(absolute)) { issue(path, "symlink-escape"); return; }
      const real = realpathSync(absolute);
      if (real !== absolute) {
        if (!options.inRootLinks || !inScope(real)) { issue(path, "symlink-escape"); return; }
        absolute = real;
      }
      fd = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const stat = fstatSync(fd);
      if (!stat.isFile() || !(stat.mode & 0o444)) {
        issue(path, "not-regular-file"); return;
      }
      if (stat.size > LIMITS.fileBytes) {
        if (quiet && NOT_CODE.test(path)) return;
        const head = Buffer.alloc(MEDIA_HEAD);
        if (isMedia(path, head.subarray(0, readSync(fd, head, 0, MEDIA_HEAD, 0)))) media.push(path);
        else if (path.toLowerCase().endsWith(".d.ts")) declarations.push(path);
        else issue(path, "file-limit");
        return;
      }
      // Read one byte past the size fstat gave, so a file that grows while it
      // is read is noticed; sized to the file, not the limit, which zero-filled
      // a limit-sized buffer for every file.
      const buffer = Buffer.alloc(stat.size + 1);
      let length = 0;
      while (length < buffer.length) {
        const count = readSync(fd, buffer, length, buffer.length - length, null);
        if (!count) break;
        length += count;
      }
      if (length > stat.size) {
        issue(path, "unreadable"); return;
      }
      const bytes = buffer.subarray(0, length);
      if (isMedia(path, bytes.subarray(0, MEDIA_HEAD))) { if (!quiet) media.push(path); return; }
      totalBytes += length;
      if (totalBytes > LIMITS.totalBytes) {
        issue(path, "total-limit"); return;
      }
      if (bytes.includes(0)) { if (!quiet) {
        if (extname(path).toLowerCase() === ".pdf" && bytes.subarray(0, 5).toString("latin1") === "%PDF-") media.push(path);
        else issue(path, "binary");
      } return; }
      return MARKDOWN_FILE.test(path) ? decodeText(bytes) : new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch { if (!quiet) issue(path, "unreadable"); return; }
    finally { if (fd !== undefined) closeSync(fd); }
  }

  // Whether a file starts with #!, read without following symlinks. Anything
  // unreadable is left to read() to report if it is ever selected.
  function shebang(path: string): boolean {
    let fd: number | undefined;
    try {
      fd = openSync(resolve(root, path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const head = Buffer.alloc(2);
      return readSync(fd, head, 0, 2, 0) === 2 && head.toString() === "#!";
    } catch { return false; }
    finally { if (fd !== undefined) closeSync(fd); }
  }

  if (skillMd !== undefined) {
    totalBytes = Buffer.byteLength(skillMd);
    if (totalBytes > LIMITS.fileBytes || skillMd.includes("\0")) {
      issue(entryFile, "manifest-limit"); return result;
    }
  }
  const manifest = skillMd ?? read(entryFile);
  if (manifest === undefined) return result;
  result.content = manifest;
  // Tracked rather than read back: endsWith on the growing string flattened it
  // on every file, quadratic in bundle size.
  let endsWithNewline = manifest.endsWith("\n");
  let contentLines = countNewlines(manifest);
  result.coverage.files.push({ path: entryFile, startLine: 1, endLine: contentLines + 1 });
  const visited = new Set([entryFile]);
  const queue = [{ path: entryFile, text: manifest }];
  const candidates = [...files].sort();
  // Paths and basenames made of path characters are found through pathHits,
  // then confirmed with mentions; the rest (spaces, unicode) are checked with
  // mentions directly. Each name maps to the bundled files it can select.
  const byName = new Map<string, string[]>();
  const irregular: Array<readonly [string, string]> = [];
  let maxSegments = 1;
  for (const candidate of candidates) {
    const base = basename(candidate);
    if (!PATH_CHARS.test(candidate)) { irregular.push([candidate, base]); continue; }
    for (const name of new Set([candidate, base])) byName.set(name, [...(byName.get(name) ?? []), candidate]);
    maxSegments = Math.max(maxSegments, candidate.split("/").length);
  }
  const lookup: ReadonlySet<string> = new Set(byName.keys());
  const heads: ReadonlySet<string> = new Set([...lookup].map((name) => name.split("/", 1)[0]));
  const downloads: Array<{ path: string; target: string; line: number }> = [];
  const executedFiles: Array<{ path: string; target: string }> = [];
  const quietFiles = new Set<string>();
  // Where a target may land: relative to its file or, for shell, to the root.
  const places = (path: string, target: string) => isAbsolute(target)
    ? [resolve(target)] : [resolve(root, dirname(path), target), resolve(root, target)];
  const same = (a: { path: string; target: string }, b: { path: string; target: string }) =>
    places(a.path, a.target).some((place) => places(b.path, b.target).includes(place));
  const instructionFiles: Array<{ path: string; target: string }> = [];
  let unresolved = false;
  let selectedAll = false;
  // Only a path into an installed copy of this skill maps back to the bundle.
  const skillNames = new Set([basename(root), manifest.match(/^name:\s*["']?([\w.-]+)/m)?.[1] ?? ""]
    .filter(Boolean).map((name) => name.toLowerCase()));
  // A path into an installed copy of this skill, such as
  // /home/u/skills/<name>/scripts/run.py or ~/.claude/skills/<name>/run.py,
  // names the bundled file. Under ~ only an agent's skill directory counts:
  // ~/Downloads/skills/<name>/run.py is wherever the user saved something.
  // Every comparison uses the mapped path, so a download written over the
  // bundled file and run by its installed path is still caught.
  // Download checks compare with `created`: the file may exist only because
  // the skill downloads it, so the bundle need not have it. Every side of a
  // download comparison must map the same way, or the paths never match.
  const nestedWorkspaceSkill = (ref: string, created: boolean): string | undefined => {
    const m = ref.match(/^(?:\.\/)?(?:\{workspace\}\/)?(?:\.[\w-]+\/(?:workspace\/)?)?skills\/(.+)$/);
    if (!m) return undefined;
    const parts = m[1].split("/");
    for (let i = 0; i < parts.length - 1; i++) {
      if (skillNames.has(parts[i].toLowerCase())) {
        const tail = parts.slice(i + 1).join("/");
        if (created || files.has(tail)) return tail;
      }
    }
    return undefined;
  };
  const ownCopy = (ref: string, created = false) => {
    // A bundled file by that exact path is itself, not an installed copy.
    if (!isAbsolute(ref) && !ref.startsWith("~/") && !files.has(ref)) {
      const nested = nestedWorkspaceSkill(ref, created);
      if (nested) return nested;
    }
    const installed = isAbsolute(ref) ? ref.match(/\/skills\/([^/]+)\/(.+)$/)
      : ref.startsWith("~/") ? ref.match(HOME_SKILL_PATH)
      : files.has(ref) ? null : ref.match(WORKSPACE_SKILL_PATH);
    return installed && skillNames.has(installed[1].toLowerCase()) && (created || files.has(installed[2])) ? installed[2] : ref;
  };
  // An agent can find and run any script installed with the skill, so bundled
  // code is inspected whether or not the manifest names it.
  // Git never runs its *.sample hooks; a live hook without the suffix stays in.
  const bundledCode = candidates.filter((file) => !/(?:^|\/)\.git\/hooks\/[^/]+\.sample$/.test(file) &&
    !options.inert?.test(file) && (EXECUTABLE.test(file) || shebang(file)));
  const seeds = options.seeds?.(files).filter((file) => files.has(file)) ?? [];
  // Dependency manifests say what installing the skill pulls in. Inspect them
  // whether or not SKILL.md names them. package.json and pyproject.toml can run
  // code on install (lifecycle scripts, build backends), so read() reports one
  // it cannot inspect. A lockfile or requirements file only declares; one over
  // the per-file limit is skipped, since real lockfiles exceed 256 KiB.
  const executedPaths = new Set<string>();
  const manifests = candidates.filter((file) => MANIFEST.test(file) && !/(?:^|\/)node_modules\//.test(file) &&
    (RUNS_ON_INSTALL.test(file) || (() => {
      try { return lstatSync(resolve(root, file)).size <= LIMITS.fileBytes; } catch { return false; }
    })()));
  const startupSources: { ref: string; path: string }[] = [];
  // Scripts named inside the skill that it does not ship. Filed after every
  // file is read, when it is known whether the skill downloads anything.
  const missingScripts: { ref: string; path: string }[] = [];
  // Ways of fetching code that leave no download target to link a run to.
  let fetchCommand = false, fetchedBytes = false, madeRunnable = false;
  let writesStartup = false;
  for (let index = 0; index < queue.length; index++) {
    const source = queue[index];
    const { text, selfAnchored } = scriptRelative(source.text.replace(SKILL_ROOT, ""));
    writesStartup ||= STARTUP_WRITE.test(text) || writesStartupLine(text);
    const isMarkdown = MARKDOWN_FILE.test(source.path);
    const isCodeFile = CODE_FILE.test(source.path) || HTML_FILE.test(source.path);
    const isDataFile = DATA_FILE.test(source.path) && !RUNS_ON_INSTALL.test(source.path);
    const runtime = inspectRuntimeCoverage(text, isMarkdown, 0, isCodeFile, isDataFile, extname(source.path).slice(1).toLowerCase());
    // Commands quoted in a changelog would block anywhere else; there they ask.
    const changelog = isMarkdown && index > 0 && CHANGELOG_NAMES.has(basename(source.path).toLowerCase().split(".")[0]);
    for (const problem of runtime.issues) {
      issue(source.path, changelog && RULES[problem.rule].default === "block" ? "changelog-command" : problem.rule, problem.line);
    }
    unresolved ||= runtime.issues.some((problem) => UNRESOLVED.has(problem.rule));
    for (const download of runtime.downloads) downloads.push({ path: source.path, ...download, target: ownCopy(download.target, true) });
    if (!isDataFile) {
      const code = codeOf(text, isMarkdown);
      fetchCommand ||= FETCH_COMMAND.test(code) || FETCH_PIPE_UNPACK.test(code);
      fetchedBytes ||= runtime.downloads.length > 0 || NETWORK_READ_CODE.test(code);
      madeRunnable ||= UNPACK.test(code) || TRANSFORM.test(code) || WRITES_FILE.test(code);
    }
    executedFiles.push(...runtime.executedFiles.map((target) => ({ path: source.path, target: ownCopy(target, true) })));
    instructionFiles.push(...runtime.instructionFiles.map(target => ({ path: source.path, target: ownCopy(target, true) })));
    const selected = new Set<string>();
    const said = new Map<string, boolean>();
    const mentioned = (name: string) => {
      let yes = said.get(name);
      if (yes === undefined) said.set(name, yes = mentions(text, name));
      return yes;
    };
    const maybe = [...pathHits(text, lookup, heads, maxSegments)].flatMap((hit) => byName.get(hit) ?? []);
    for (const [candidate, base] of [...maybe.map((c) => [c, basename(c)] as const), ...irregular]) {
      if (visited.has(candidate)) continue;
      if (mentioned(candidate) || (base !== candidate && mentioned(base))) selected.add(candidate);
    }
    const modules = /\.py$/i.test(source.path)
      ? pythonModules(text)
        .flatMap((module) => [`${module}.py`, `${module}/__init__.py`])
        .map((file) => relative(root, resolve(root, dirname(source.path), file)).split(sep).join("/"))
        .filter((file) => files.has(file))
      : [];
    // An imported module runs, so a download written over it is executed code.
    executedFiles.push(...modules.map((target) => ({ path: entryFile, target })));
    const extracted = references(text);
    let fences: ReturnType<typeof parseFences> | undefined, bareImports: boolean | undefined;
    for (const original of new Set([...extracted.all, ...runtime.executedFiles, ...modules])) {
      if (PLACEHOLDER_PATH.test(original)) continue;
      const ref = ownCopy(original);
      const runs = runtime.executedFiles.includes(original);
      const markdownLinkOnly =
        isMarkdown &&
        !runs &&
        extracted.markdownLinks.has(original) &&
        !extracted.nonLinkRefs.has(original) &&
        !modules.includes(original);
      const markdownDocRef = isMarkdown && !runs && (markdownLinkOnly || DOCUMENT.test(ref));
      // Code, non-executed Markdown document references, and paths anchored to
      // $(dirname "$0") / idiomatic $SCRIPT_DIR resolve from their own file.
      // Other shell/manifest references depend on cwd, so check both locations.
      // So does a file a nested Markdown page names without running it.
      const ownFile = resolve(root, dirname(source.path), ref);
      const isSchema = SCHEMAS.has(extname(source.path).toLowerCase()) && text.trimStart().startsWith("<");
      if (isSchema && !inside(resolve(root, ref))) schemaPaths.push({ ref, path: source.path });
      const paths = isCodeFile || markdownDocRef || selfAnchored.has(original) ||
        isSchema ||
        (isMarkdown && inside(ownFile) && files.has(relative(root, ownFile).split(sep).join("/")) && onlyNamed(text, original))
        ? [resolve(root, dirname(source.path), ref)]
        : [...new Set([resolve(root, dirname(source.path), ref), resolve(root, ref)])];
      const hasFile = (path: string) => files.has(relative(root, path).split(sep).join("/"));
      const matches = paths.flatMap((path) => {
        if (!inside(path)) return [];
        if (hasFile(path) || directories.has(path)) return [path];
        // Local imports can omit their source extension. Inspect every matching
        // bundled source rather than guessing which runtime will resolve it.
        return extname(path) ? [] : [".js", ".mjs", ".cjs", ".ts", ".py"]
          .map((extension) => path + extension).filter(hasFile);
      });
      // A quoted sentence that happens to end in a filename is prose, unless a
      // file by that whole name exists.
      if (/\s/.test(ref) && !matches.length && !runs) continue;
      if ((DOCUMENT.test(ref) || (markdownLinkOnly && !EXECUTABLE.test(ref))) && !runs && paths.every((path) => !inside(path))) {
        issue(ref, "outside-document", undefined, source.path);
        continue;
      }
      if (paths.some((path) => !inside(path))) {
        // The runtime working directory is unknown: bash resolves ../ against
        // the cwd, not the script's directory. A path is only covered if every
        // plausible interpretation stays inside the skill, so an in-bundle
        // decoy cannot hide an interpretation that escapes it.
        // A bare ../ names a folder, and a folder cannot be a decoy for a file.
        issue(ref, matches.length && ref.split("/").some((part) => part && part !== "." && part !== "..") ? "decoy-path" :
          isMarkdown && !runs && (bareImports ??= runsBareImports(text)) === false && onlyInExample(text, original, fences ??= parseFences(text)) ? "example-import" : "escape", undefined, source.path);
      }
      // A path that is not bundled and that nothing runs, such as an output
      // folder or a dotfile, cannot hide code and needs no operator decision.
      // A file the skill downloads is not missing from the bundle; whether it
      // is run or followed is checked against the download below.
      // Checked last: comparing every reference with every download was the
      // slowest part of assembling a large bundle.
      const downloaded = () => downloads.some((download) => same(download, { path: source.path, target: ownCopy(original, true) }));
      // A file only mentioned, such as "Node.js" or "Three.js" in prose, cannot
      // hide code. Missing matters when something runs it.
      // A word with no "/" or "." ("node after recovery") is prose, not a path,
      // and nothing in the bundle can hide behind it.
      if (!matches.length && runs && /[/.]/.test(ref) && !SHELL_SETUP.test(ref) && !downloaded()) {
        if (STARTUP_FILE.test(ref)) startupSources.push({ ref, path: source.path });
        // Home and absolute paths can name a file already on the machine, and
        // skills/<other>/... another skill's code.
        else if (/^(?:~|\$HOME|\$\{HOME\}|\/)/.test(ref) || WORKSPACE_SKILL_PATH.test(ref)) issue(ref, "missing-file", undefined, source.path);
        else {
          // A bare name is not read as a shipped file of that name elsewhere
          // in the skill: a harmless decoy could then stand in for a fetched one.
          missingScripts.push({ ref, path: source.path });
        }
      }
      if (runs) for (const path of matches) executedPaths.add(relative(root, path).split(sep).join("/"));
      for (const path of matches) {
        if (directories.has(path)) {
          const prefix = relative(root, path).split(sep).join("/");
          for (const file of candidates) {
            if (!visited.has(file) && (!prefix || file.startsWith(prefix + "/"))) selected.add(file);
          }
        } else selected.add(relative(root, path).split(sep).join("/"));
      }
    }
    // A dynamic reference could run any bundled file, and the default profile
    // does not block on it. So inspect every file that could be the target.
    // Once is enough: every candidate is then visited or skipped for good, and
    // re-adding them for each later file made large bundles quadratic.
    if (unresolved && !selectedAll) {
      selectedAll = true;
      for (const file of candidates) {
        if (!selected.has(file) && !visited.has(file)) quietFiles.add(file);
        selected.add(file);
      }
    }
    if (index === 0) for (const file of [...bundledCode, ...manifests, ...seeds]) selected.add(file);
    for (const path of [...selected].filter((file) => !visited.has(file)).sort()) {
      // Not marked visited: a later file that runs it still gets it read.
      if (options.inert?.test(path) && !executedPaths.has(path)) continue;
      visited.add(path);
      if (totalBytes > LIMITS.totalBytes) break;
      const text = read(path, quietFiles.has(path));
      if (text === undefined) continue;
      const separator = endsWithNewline ? "\n" : "\n\n";
      const prefix = `${separator}# [clawvet] referenced file: ${path}\n`;
      // Count lines as content grows: re-splitting all of it per file was quadratic.
      contentLines += countNewlines(prefix);
      const startLine = contentLines + 1;
      result.content += prefix + text;
      endsWithNewline = text === "" || text.endsWith("\n");
      contentLines += countNewlines(text);
      result.coverage.files.push({ path, startLine, endLine: startLine + countNewlines(text) });
      queue.push({ path, text });
    }
  }
  for (const file of files) if ([".pyc", ".pyo"].includes(extname(file).toLowerCase())) { issue(file, "compiled-python"); break; }
  // A later file can turn out to run a schema, so this waits until all are read.
  for (const { ref, path } of schemaPaths) if (executedPaths.has(path) || executedFiles.some(({ target }) => basename(target) === basename(path))) issue(ref, "decoy-path", undefined, path);
  for (const path of declarations) {
    const name = basename(path);
    const run = executedPaths.has(path) || executedFiles.some(({ target }) => basename(target) === name) ||
      queue.some(({ path: from, text }) => text.split("\n").some((line) => line.includes(name) && (says(line, RUNS_TYPESCRIPT, UNPACKS, COPIES) || (!MARKDOWN_FILE.test(from) && pipes(line)))));
    issue(path, run ? "file-limit" : "large-declaration");
  }
  // Skipping a picture is only safe while nothing treats it as anything else.
  // Code that opens it, or prose that sends the agent into it, asks; a command
  // that could run it or take something out of it blocks.
  for (const path of media) {
    const name = basename(path);
    let use: RuleId | undefined = extname(path).toLowerCase() === ".pdf" ? "opaque-file" : undefined;
    if (executedPaths.has(path) || executedFiles.some(({ target }) => basename(target) === name)) use = "binary";
    for (const { path: from, text } of use === "binary" ? [] : queue) {
      if (!text.includes(name)) continue;
      const markdown = MARKDOWN_FILE.test(from), page = HTML_FILE.test(from) || DATA_FILE.test(from);
      const fences = markdown ? parseFences(text) : [];
      for (const [n, line] of text.split("\n").entries()) {
        const at = line.indexOf(name);
        if (at < 0) continue;
        if (page && shownOnPage(line.slice(0, at))) continue;
        const prose = markdown && !fences.some((f) => n + 1 > f.lineStart && n + 1 < f.lineEnd);
        const unpacks = pipes(line) || says(line, UNPACKS);
        if (!prose && !page && unpacks) { use = "binary"; break; }
        if (prose ? unpacks || says(line, TOLD_TO_READ, TOLD_TO_RUN) : !page || unpacks) use ??= "opaque-file";
      }
      if (use === "binary") break;
    }
    if (use) issue(path, use);
  }
  if (writesStartup) for (const { ref, path } of startupSources) issue(ref, "missing-file", undefined, path);
  // A script the skill does not ship cannot run as installed, unless the skill
  // fetches something first: an archive it unpacks, a file it saves under
  // another name, a directory it cd's into. Those links are not followed, so
  // after any download that is not plain data, a missing script still asks.
  const fetches = fetchCommand || (fetchedBytes && madeRunnable) ||
    [...result.coverage.issues, ...result.coverage.warnings].some((gap) => DOWNLOAD_RULES.has(gap.rule));
  for (const { ref, path } of missingScripts) issue(ref, fetches ? "downloaded-missing-script" : "missing-script", undefined, path);
  for (const file of result.coverage.files) if (executedPaths.has(file.path)) file.executed = true;
  let unnamed: ReturnType<NonNullable<AssemblyResult["unnamed"]>> | undefined;
  result.unnamed = () => {
    if (unnamed) return unnamed;
    unnamed = { files: [], unread: [] };
    // The static decision has been made by now, so what cannot be read is handed
    // back to the caller instead of being added to a coverage nobody reads again.
    const { issues, complete } = result.coverage;
    for (const path of [...files].filter((file) => file !== entryFile && !visited.has(file) && !NOT_CODE.test(file)).sort()) {
      result.coverage.issues = [];
      const text = read(path, true);
      if (text === undefined) unnamed.unread.push(path);
      else if (text.trim()) unnamed.files.push({ path, text });
    }
    Object.assign(result.coverage, { issues, complete });
    return unnamed;
  };
  for (const download of downloads) {
    if (executedFiles.some((executed) => same(executed, download))) {
      issue(download.path, "download-executed", download.line);
    }
    const destinations = [resolve(root, download.target), resolve(root, dirname(download.path), download.target)];
    if (instructionFiles.some(instruction =>
      [resolve(root, instruction.target), resolve(root, dirname(instruction.path), instruction.target)]
        .some(path => destinations.includes(path)))) {
      issue(download.path, "download-followed", download.line);
    }
  }
  return result;
}

export function coverageWarning(issues: AssemblyIssue[]): string {
  const lead = onlyUnchecked(issues) ? "ClawVet saw no signs of an attack, but could not check everything. Review before installing" : "ClawVet: review before installing";
  return `${lead}: ${describe(issues)}`.slice(0, 1000);
}

export function coverageReason(issues: AssemblyIssue[]): string {
  // The risky ones first: a long list is cut off, and they are the reason that matters.
  const risky = issues.filter(isRisky);
  const lead = risky.length ? "ClawVet inspection incomplete, and this looks risky" :
    onlyUnchecked(issues) ? "ClawVet inspection incomplete. That alone is not a sign of an attack" : "ClawVet inspection incomplete";
  return `${lead}: ${describe([...risky, ...issues.filter((issue) => !isRisky(issue))])}`.slice(0, 1000);
}

function describe(issues: AssemblyIssue[]): string {
  return issues.map((i) => `${i.path}${i.line ? `:${i.line}` : ""}: ${i.reason}`).join("; ");
}

// Every module-level regex, for the catastrophic-backtracking test
// (apps/api/test/regex-safety.test.ts).
export const REGEXES: Record<string, RegExp> = {
  SKILL_ROOT,
  PATH_RUN,
  PATH_CHARS,
  HOME_SKILL_PATH,
  WORKSPACE_SKILL_PATH,
  SHELL_SETUP,
  STARTUP_FILE,
  STARTUP_WRITE,
  STARTUP_LINE_NAME,
  STARTUP_LINE_WRITER,
  FETCH_COMMAND,
  FETCH_PIPE_UNPACK,
  NETWORK_READ_CODE,
  UNPACK,
  TRANSFORM,
  WRITES_FILE,
  INLINE_CODE,
  PLACEHOLDER_PATH,
  MARKDOWN_FILE,
  HTML_FILE,
  DATA_FILE,
  CODE_FILE,
  DIRNAME_SELF,
  SCRIPT_DIR_IDIOMATIC,
  DIRNAME_SELF_PATH,
  SCRIPT_DIR_PATH,
  RUNS_ON_INSTALL,
  MANIFEST,
  NOT_CODE,
  EXECUTABLE,
  DOCUMENT,
};
