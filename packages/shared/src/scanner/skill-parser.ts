import { parse as parseYaml } from "yaml";
import type { BundledFile, ParsedSkill, SkillFrontmatter, CodeBlock } from "../types.js";
import { fileLanguage, isCode } from "./sources.js";

const FRONTMATTER_RE = /^---\r?\n([\s\S]*?)\r?\n---/;
// An opening fence: blockquote markers, any indentation (fences nested in list
// items are indented past CommonMark's three spaces), then three or more
// backticks or tildes and an optional info string. A regex over the whole text
// that wanted ```` ```lang\n ```` skipped ```` ```python title="x" ```` and
// paired the next closing fence as an opener, flipping code and prose for every
// fence after it.
const FENCE_OPEN = /^((?:[ \t]*>)*[ \t]*)(`{3,}|~{3,})([^\n]*)$/;
const URL_RE = /https?:\/\/[^\s"'<>\])+]+/gi;
const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
// A name has at most 127 parts. Without that limit "a.a.a." took a time that grew with the square of its length.
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,126}[a-z]{2,}\b/gi;

const text = (value: unknown) => (typeof value === "string" ? value : undefined);
const names = (value: unknown) => (Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : undefined);

/**
 * Frontmatter is untrusted YAML: it can parse to null, a list, or a number
 * where a name belongs. Keep only the shapes the scanner reads, so a skill
 * cannot crash the scan (and fail the gate closed) with `name: 123`.
 */
export function normalizeFrontmatter(raw: unknown): SkillFrontmatter {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const fm = { ...(raw as Record<string, unknown>) } as Record<string, unknown>;
  for (const key of ["name", "description", "version"]) {
    // A YAML number such as `version: 1.2` is still the author's version.
    if (typeof fm[key] === "number") fm[key] = String(fm[key]);
    else if (fm[key] !== undefined && typeof fm[key] !== "string") delete fm[key];
  }
  const openclaw = (fm.metadata as { openclaw?: unknown } | undefined)?.openclaw;
  if (fm.metadata !== undefined && (typeof fm.metadata !== "object" || fm.metadata === null || Array.isArray(fm.metadata))) delete fm.metadata;
  else if (openclaw !== undefined) {
    const oc = openclaw && typeof openclaw === "object" && !Array.isArray(openclaw) ? openclaw as Record<string, unknown> : {};
    const requires = oc.requires && typeof oc.requires === "object" && !Array.isArray(oc.requires) ? oc.requires as Record<string, unknown> : undefined;
    const cleaned = { ...oc, ...(requires ? { requires: { ...requires, env: names(requires.env), bins: names(requires.bins) } } : { requires: undefined }) };
    fm.metadata = { ...(fm.metadata as object), openclaw: cleaned };
  }
  return fm as SkillFrontmatter;
}

// `key: value` with at least one space or tab after the colon, as YAML needs.
const SIMPLE_YAML_LINE = /^([A-Za-z_][A-Za-z0-9_-]*):[ \t]+(.*)$/;
// 3-part semver (`1.0.0`, `0.20.0-beta.1+build.4`): only ASCII alphanumerics
// plus `.`, `-`, `+`, starting with `\d+\.\d+\.\d+`, so YAML always reads it
// as a plain string rather than a float or int.
const SIMPLE_SEMVER = /^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$/;
// A value YAML would read as anything but a plain string, or might: a leading
// indicator, a mapping or comment inside it, a trailing colon, whitespace other
// than space and tab (YAML keeps an NBSP that String.trim drops), a control
// character, a backslash, or a scalar that resolves to null, a boolean or a
// number (any value starting with a digit, sign or dot is left to `yaml`,
// except 3-part semver above).
const YAML_NOT_PLAIN_STRING = /^[-?:,[\]{}#&*!|>'"%@`+.\d~]|:$|:[ \t]|#|\\|[^\S \t]|[\x00-\x08\x0b-\x1f\x7f]|^(?:true|false|yes|no|on|off|y|n|null)$/i;
const YAML_RESERVED_KEY = /^(?:true|false|yes|no|on|off|y|n|null|__proto__)$/i;

/**
 * Fast path for flat `key: plain string` frontmatter, the usual SKILL.md shape.
 * It must give exactly what `yaml` gives, so it returns undefined (and `yaml`
 * parses) on anything else: nesting, quoting, flow, multiline, comments,
 * duplicate keys, or a value YAML would not read as a plain string.
 */
export function parseSimpleFrontmatter(raw: string): Record<string, unknown> | undefined {
  const out: Record<string, unknown> = Object.create(null);
  let empty = true;
  for (let line of raw.split("\n")) {
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (/^[ \t]*$/.test(line)) continue;
    const m = SIMPLE_YAML_LINE.exec(line);
    if (!m) return undefined;
    const key = m[1];
    const val = m[2].replace(/[ \t]+$/, "");
    if (!val || (YAML_NOT_PLAIN_STRING.test(val) && !SIMPLE_SEMVER.test(val)) || YAML_RESERVED_KEY.test(key) || key in out) return undefined;
    out[key] = val;
    empty = false;
  }
  // Empty frontmatter is null to `yaml`; let it decide.
  return empty ? undefined : out;
}

/**
 * `files` are the bundled files the CLI appended to `content`. Fences are read
 * inside each prose file on its own, so a fence left open in one file cannot
 * swallow the next one, and code files contribute none.
 */
/** Drop a leading UTF-8 byte-order mark, which editors on Windows often add. */
export const stripBom = (text: string) => text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;

export function parseSkill(content: string, files: BundledFile[] = [], precomputedLines?: string[]): ParsedSkill {
  content = stripBom(content);
  let frontmatter: SkillFrontmatter = {};
  let body = content;

  if (content.startsWith("---\n") || content.startsWith("---\r\n")) {
    const fmMatch = FRONTMATTER_RE.exec(content);
    if (fmMatch) {
      const fast = parseSimpleFrontmatter(fmMatch[1]);
      if (fast !== undefined) {
        frontmatter = normalizeFrontmatter(fast);
      } else {
        try {
          frontmatter = normalizeFrontmatter(parseYaml(fmMatch[1]));
        } catch {
          frontmatter = {};
        }
      }
      body = content.slice(fmMatch[0].length).trim();
    }
  }

  const codeBlocks = files.length ? fencesByFile(content, files, precomputedLines) : parseFences(content, precomputedLines);

  const urls = content.includes("://") ? [...new Set(content.match(URL_RE) || [])] : [];
  const hasDot = content.includes(".");
  const ipAddresses = hasDot ? [...new Set(content.match(IP_RE) || [])] : [];
  const domains = hasDot ? [...new Set(content.match(DOMAIN_RE) || [])] : [];

  return {
    frontmatter,
    body,
    codeBlocks,
    urls,
    ipAddresses,
    domains,
    rawContent: content,
  };
}

function fencesByFile(content: string, files: BundledFile[], precomputedLines?: string[]): CodeBlock[] {
  const lines = precomputedLines ?? content.split("\n");
  const blocks: CodeBlock[] = [];
  // If a caller only passed appended files starting past line 1 (e.g., scripts
  // after SKILL.md), still parse fences in the uncovered leading document.
  const minStart = Math.min(...files.map((f) => f.startLine));
  if (minStart > 1) {
    const head = lines.slice(0, minStart - 1).join("\n");
    for (const block of parseFences(head)) {
      blocks.push(block);
    }
  }
  for (const file of files) {
    const text = lines.slice(file.startLine - 1, file.endLine).join("\n");
    if (file.executed || isCode(fileLanguage(file, text))) continue;
    for (const block of parseFences(text)) {
      blocks.push({ ...block, lineStart: block.lineStart + file.startLine - 1, lineEnd: block.lineEnd + file.startLine - 1 });
    }
  }
  return blocks.sort((a, b) => a.lineStart - b.lineStart);
}

/**
 * Fenced code blocks by line. A block closes at a fence of the same character,
 * at least as long, with nothing after it; an unclosed block runs to the end,
 * as in CommonMark. `lineStart` and `lineEnd` are the fence lines; `info` is
 * the language word as written, empty when there is none.
 */
export function parseFences(content: string, precomputedLines?: string[]): (CodeBlock & { info: string; closed: boolean })[] {
  // Fast exit when no fence marker appears anywhere in the text.
  if (!content.includes("```") && !content.includes("~~~")) return [];
  const rawLines = precomputedLines ?? content.split("\n");
  const hasCR = content.includes("\r");
  let lines = hasCR ? rawLines.map((l) => (l.endsWith("\r") ? l.slice(0, -1) : l)) : rawLines;
  // A byte-order mark ahead of an opening fence on line 1 hid the fence.
  if (lines[0]?.charCodeAt(0) === 0xfeff) lines = [lines[0].slice(1), ...lines.slice(1)];
  const blocks: (CodeBlock & { info: string; closed: boolean })[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.includes("```") && !line.includes("~~~")) continue;
    const open = FENCE_OPEN.exec(line);
    if (!open) continue;
    const [, prefix, fence, infoText] = open;
    // A backtick fence's info string cannot contain a backtick: that is inline code.
    if (fence[0] === "`" && infoText.includes("`")) continue;
    const quotes = (prefix.match(/>/g) ?? []).length;
    const strip = (line: string) => {
      let rest = line;
      for (let q = 0; q < quotes; q++) rest = rest.replace(/^[ \t]*> ?/, "");
      return rest;
    };
    const close = new RegExp(`^[ \\t]*${fence[0] === "`" ? "`" : "~"}{${fence.length},}\\s*$`);
    let end = i + 1;
    while (end < lines.length && !close.test(strip(lines[end]))) end++;
    const body = lines.slice(i + 1, end).map(strip);
    const info = infoText.trim().split(/[\s{,]/)[0]?.replace(/^\./, "") ?? "";
    blocks.push({
      language: info || "unknown",
      info,
      closed: end < lines.length,
      content: body.length ? body.join("\n") + "\n" : "",
      lineStart: i + 1,
      lineEnd: Math.min(end, lines.length - 1) + 1,
    });
    i = end;
  }
  return blocks;
}
