import type { Finding, SourceFile, SourceLanguage } from "../types.js";
import { parseSkill } from "./skill-parser.js";
import { runStaticAnalysis } from "./static-analysis.js";
import { isCode } from "./sources.js";
import { countNewlines, lineIndex } from "./lines.js";

// Bounded, deterministic static literal deobfuscation pass.
// Decodes constant base64 (shell, JS/TS, Python, PowerShell UTF-16LE), hex
// escapes/buffers, String.fromCharCode / Python chr(), and simple short-piece
// string literal concatenations into bounded synthetic child sources and
// constant-folded copies for static analysis, Tree-sitter dataflow, and
// capability extraction.

const MAX_DEPTH = 3;
const MAX_CHILDREN = 32;
const MAX_TOTAL_DECODED_BYTES = 65_536;
const MIN_PAYLOAD_CHARS = 4;
// Encoded literals have no length cap of their own: a 32 KB cap here once left
// a longer literal undecoded with nothing reported. MAX_TOTAL_DECODED_BYTES
// bounds the work, and addDecoded reports what it drops.

export interface DecodedPayload {
  /** Synthetic source representing the standalone decoded text. */
  source: SourceFile;
  /** Original 1-based line in the skill bundle where the encoded literal appeared. */
  originLine: number;
  /** Decoder that extracted this payload. */
  kind: "base64" | "powershell-enc" | "hex" | "charcode";
}

export interface FoldedSource {
  /** In-place constant-folded copy of the original source file. */
  source: SourceFile;
  /** Original 1-based line numbers whose text changed during folding. */
  changedLines: Set<number>;
  /**
   * Lines where only high and critical hits count. A shell copy with continued
   * lines joined (facts/normalize.ts) puts a whole command on one line, where
   * line-bound context patterns meet for the first time; that is not hiding.
   */
  severeOnly?: Set<number>;
}

export interface DeobfuscationResult {
  decoded: DecodedPayload[];
  folded: FoldedSource[];
  /** Obfuscation findings for explicitly obfuscated command/API literals. */
  findings: Finding[];
  /** Payloads left undecoded because a child or byte cap was full, and the first one's line. */
  dropped?: { count: number; line: number };
}

// Security-relevant commands, APIs, and credential paths that have no ordinary
// reason to be hidden inside hex escapes, char-code arrays, or encoded literals.
// "node", "nc", "ruby", "perl" and "python" are also ordinary words and JSON
// keys ({"node": "root", "state": "NC"}), so those count only when run: with a
// flag, a script or an address after them.
const SENSITIVE_DECODED_TOKEN = new RegExp(
  [
    "\\b(?:curl|wget|bash|zsh|powershell|pwsh|cmd\\.exe|",
    "child_process|execSync|execFile|spawnSync|",
    "chmod|crontab|systemctl|xmrig|stratum\\+)\\b",
    // Paths start with "/" or ".", where a leading \\b can only match after a
    // word character, so they sit outside the \\b group.
    "|/bin/(?:ba|z|da)?sh\\b|/etc/(?:passwd|shadow)\\b|\\.ssh/id_\\w*|\\.aws/credentials\\b|\\.kube/config\\b",
    // Run with a flag, a script (a ~ or quoted path too), an IP, or a host and port.
    "|\\b(?:nc|ncat|netcat|node|ruby|perl|python(?:[23](?:\\.\\d{1,2})?)?)\\s+(?:-{1,2}[A-Za-z]|[\"']?[\\w./~-]{1,200}\\.(?:js|mjs|cjs|py|rb|pl)\\b|\\d{1,3}(?:\\.\\d{1,3}){3}\\b|[\\w-]{1,63}(?:\\.[\\w-]{1,63}){1,10}\\s+\\d{2,5}\\b)",
  ].join(""),
  "i",
);

/** True if text looks like printable UTF-8 source/text rather than binary data (PNG, zip, random bytes). */
export function isPrintableText(text: string): boolean {
  if (text.length < MIN_PAYLOAD_CHARS) return false;
  let bad = 0;
  let replacement = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0) return false;
    if (c === 0xfffd) { replacement++; bad++; continue; }
    if (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) bad++;
    else if (c === 0x7f) bad++;
  }
  return bad / text.length <= 0.08 && replacement / text.length <= 0.02;
}

function decodeBase64Utf8(raw: string): string | undefined {
  const cleaned = raw.replace(/-/g, "+").replace(/_/g, "/");
  if (cleaned.length < 8) return undefined;
  const padded = cleaned.length % 4 === 0 ? cleaned : cleaned + "=".repeat(4 - (cleaned.length % 4));
  if (!/^[A-Za-z0-9+/]+=*$/.test(padded)) return undefined;
  const buf = Buffer.from(padded, "base64");
  if (buf.length < 4) return undefined;
  const text = buf.toString("utf8");
  return isPrintableText(text) ? text : undefined;
}

function decodePowerShellBase64(raw: string): string | undefined {
  if (raw.length < 8) return undefined;
  const padded = raw.length % 4 === 0 ? raw : raw + "=".repeat(4 - (raw.length % 4));
  if (!/^[A-Za-z0-9+/]+=*$/.test(padded)) return undefined;
  const buf = Buffer.from(padded, "base64");
  if (buf.length < 4) return undefined;
  // PowerShell -EncodedCommand uses UTF-16LE (even byte length, typically alternating NUL high bytes for ASCII).
  if (buf.length % 2 === 0) {
    const utf16 = buf.toString("utf16le");
    if (isPrintableText(utf16)) return utf16;
  }
  // Fallback: some hand-crafted payloads base64-encode UTF-8 instead of UTF-16LE.
  const utf8 = buf.toString("utf8");
  return isPrintableText(utf8) ? utf8 : undefined;
}

function decodeHexBuffer(hex: string): string | undefined {
  if (hex.length < 8 || hex.length % 2 !== 0) return undefined;
  if (!/^[0-9a-fA-F]+$/.test(hex)) return undefined;
  const text = Buffer.from(hex, "hex").toString("utf8");
  return isPrintableText(text) ? text : undefined;
}

function decodeHexEscapes(body: string): { text: string; count: number } | undefined {
  let count = 0;
  const bytes: number[] = [];
  for (let i = 0; i < body.length; i++) {
    if (body[i] === "\\" && body[i + 1] === "x" && i + 3 < body.length) {
      const hex = body.slice(i + 2, i + 4);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        count++;
        i += 3;
        continue;
      }
    }
    const ch = Buffer.from(body[i], "utf8");
    for (const b of ch) bytes.push(b);
  }
  if (count < 3) return undefined;
  const text = Buffer.from(bytes).toString("utf8");
  return isPrintableText(text) ? { text, count } : undefined;
}

function decodeCharCodes(nums: number[]): string | undefined {
  if (nums.length < 3 || nums.length > 512) return undefined;
  if (nums.some((n) => !Number.isInteger(n) || n < 9 || n > 0x10ffff)) return undefined;
  const text = String.fromCodePoint(...nums);
  return isPrintableText(text) ? text : undefined;
}

/** Infer the best source language for a standalone decoded payload so dataflow & static analysis run cleanly. */
function inferDecodedLanguage(text: string, hint: SourceLanguage): SourceLanguage {
  if (hint === "powershell" || /\b(?:Invoke-Expression|IEX|New-Object\s+Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod)\b/i.test(text)) {
    return "powershell";
  }
  if (/\b(?:import\s+(?:os|sys|subprocess|urllib|requests|socket|base64)|os\.system|subprocess\.(?:run|Popen|call))\b/.test(text)) {
    return "python";
  }
  if (/\b(?:require\s*\(|child_process|process\.env|fetch\s*\(|Buffer\.from)\b/.test(text)) {
    return "javascript";
  }
  return "shell";
}

// Linear-time literal extractors: no nested quantifiers, and each starts at a
// fixed call or command, so a long run is walked once per start.
const SHELL_B64_PIPE = /\b(?:echo(?:\s+-[neE]{1,4}){0,3}|printf)\s+['"]?([A-Za-z0-9+/=_-]{8,})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b/g;
const SHELL_B64_HERESTR = /\bbase64\s+(?:-d|--decode|-D)\s*<<<\s*['"]?([A-Za-z0-9+/=_-]{8,})['"]?/g;
const JS_BUFFER_B64 = /\bBuffer\.from\s*\(\s*(['"])([A-Za-z0-9+/=_-]{8,})\1\s*,\s*(['"])base64(?:url)?\3\s*\)(?:\.toString\s*\(\s*(?:(['"])utf-?8\4)?\s*\))?/g;
const JS_ATOB = /(?<![\w$])atob\s*\(\s*(['"])([A-Za-z0-9+/=_-]{8,})\1\s*\)/g;
const PY_B64 = /\bb64decode\s*\(\s*b?(['"])([A-Za-z0-9+/=_-]{8,})\1\s*\)(?:\.decode\s*\([^)\n]{0,30}\))?/g;
const PS_ENC = /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}\s-(?:e|ec|enc|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{8,})['"]?/gi;
const JS_BUFFER_HEX = /\bBuffer\.from\s*\(\s*(['"])([0-9a-fA-F]{12,})\1\s*,\s*(['"])hex\3\s*\)(?:\.toString\s*\(\s*(?:(['"])utf-?8\4)?\s*\))?/g;
const PY_HEX = /\bbytes\.fromhex\s*\(\s*(['"])([0-9a-fA-F]{12,})\1\s*\)(?:\.decode\s*\([^)\n]{0,30}\))?/g;
const HEX_STRING = /(['"])((?:\\x[0-9a-fA-F]{2}|[^\\'"\n]){3,4096})\1/g;
const JS_FROM_CHAR_CODE = /\bString\.fromCharCode\s*\(\s*(\d{1,3}(?:\s*,\s*\d{1,3}){2,511})\s*\)/g;
const PY_CHR_CONCAT = /\bchr\(\s*\d{1,3}\s*\)(?:\s*\+\s*chr\(\s*\d{1,3}\s*\)){2,511}/g;
const PY_CHR_JOIN = /(['"])\1\.join\s*\(\s*\[\s*(?:chr\(\s*\d{1,3}\s*\)(?:\s*,\s*chr\(\s*\d{1,3}\s*\)){2,511})\s*\]\s*\)/g;
// A joined literal worth a second parse: a command, API, address or secret path
// that was split to hide it. "hello" + " " + "world" is not, and folding every
// concatenation re-parsed most code files a second time.
const FOLD_WORTHY = new RegExp(
  SENSITIVE_DECODED_TOKEN.source +
    "|(?:https?|ftp|wss?):|\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b|~\\/\\.|\\$HOME|\\.(?:ssh|aws|env|kube|gnupg|npmrc|netrc)\\b" +
    "|\\b(?:eval|exec|spawn|system|popen|fetch|request|socket|import|require|base64|atob|subprocess|os\\.)",
  "i",
);
// The call a concatenation is the argument of: require( import( __import__( import_module(.
const MODULE_CALL_BEFORE = /(?:\brequire|\bimport|\b__import__|\bimport_module)\s*\(\s*$/;
const STRING_CONCAT = /(?<!\\)(['"])([^'"\\\n]{1,64})\1(?:\s*\+\s*(['"])([^'"\\\n]{1,64})\3){1,63}/g;

interface Budget {
  children: number;
  bytes: number;
  seen: Set<string>;
  dropped?: { count: number; line: number };
}

function addDecoded(
  out: DecodedPayload[],
  findings: Finding[],
  budget: Budget,
  text: string,
  originSource: SourceFile,
  originLine: number,
  kind: DecodedPayload["kind"],
  hintLanguage: SourceLanguage,
  flagSensitiveLiteral: boolean,
): boolean {
  if (budget.children >= MAX_CHILDREN || budget.bytes + text.length > MAX_TOTAL_DECODED_BYTES) {
    // Left out of every later pass, so a padded skill must not read as fully analysed.
    budget.dropped = budget.dropped ?? { count: 0, line: originLine };
    budget.dropped.count++;
    return false;
  }
  const dedupKey = `${originLine}\u0000${text}`;
  if (budget.seen.has(dedupKey)) return false;
  budget.seen.add(dedupKey);
  budget.children++;
  budget.bytes += text.length;
  const language = inferDecodedLanguage(text, hintLanguage);
  out.push({
    source: {
      path: `${originSource.path} [decoded:${kind}@L${originLine}]`,
      language,
      text,
      startLine: originLine,
      endLine: originLine,
    },
    originLine,
    kind,
  });
  if (flagSensitiveLiteral && SENSITIVE_DECODED_TOKEN.test(text)) {
    findings.push({
      category: "obfuscation",
      severity: "critical",
      title: "Obfuscated command or API literal",
      description: `An encoded ${kind} literal decodes to a security-sensitive command or API reference ("${text.replace(/\s+/g, " ").slice(0, 120)}").`,
      evidence: text.replace(/\s+/g, " ").slice(0, 160),
      lineNumber: originLine,
      analysisPass: "deobfuscate",
      confidence: 0.9,
      fix: "Replace obfuscated literals with plain-text strings so users can review what runs.",
    });
  }
  return true;
}

/**
 * Constant-fold obfuscated literals inside a code source file (hex escapes,
 * String.fromCharCode, Python chr(), constant base64/hex buffers, and short
 * string concatenations). Returns undefined when nothing changed.
 */
function foldSource(
  source: SourceFile,
  decodedOut: DecodedPayload[],
  findings: Finding[],
  budget: Budget,
): FoldedSource | undefined {
  if (!isCode(source.language)) return undefined;
  const origLines = source.text.split("\n");
  let text = source.text;
  let changed = false;
  // Each pass replaces in the text the previous one left, so offsets index
  // that text. Every replacement keeps the newlines it replaced, so a line
  // number there is a line number in the original.
  let lineOf = lineIndex(text);
  const absLine = (index: number) => source.startLine + lineOf(index) - 1;
  const fold = (re: RegExp, replace: (whole: string, ...rest: any[]) => string) => {
    re.lastIndex = 0;
    lineOf = lineIndex(text);
    text = text.replace(re, (whole: string, ...rest: any[]) => {
      const out = replace(whole, ...rest);
      if (out === whole) return whole;
      const lost = countNewlines(whole) - countNewlines(out);
      return lost > 0 ? out + "\n".repeat(lost) : out;
    });
  };

  // 1. Hex-escaped string literals ("\x63\x75\x72\x6c...")
  if (text.includes("\\x")) {
    fold(HEX_STRING, (whole, _q: string, body: string, offset: number) => {
      if (!body.includes("\\x")) return whole;
      const res = decodeHexEscapes(body);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res.text, source, absLine(offset), "hex", source.language, true);
      return JSON.stringify(res.text);
    });
  }

  // 2. String.fromCharCode(99, 117, 114, 108)
  if (text.includes("fromCharCode")) {
    fold(JS_FROM_CHAR_CODE, (whole, argList: string, offset: number) => {
      const nums = argList.split(",").map((s) => Number(s.trim()));
      const res = decodeCharCodes(nums);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "charcode", source.language, true);
      return JSON.stringify(res);
    });
  }

  // 3. Python chr(99) + chr(117) + ... and "".join([chr(99), ...])
  if (text.includes("chr(")) {
    const foldChr = (whole: string, offset: number) => {
      const nums = [...whole.matchAll(/chr\(\s*(\d{1,3})\s*\)/g)].map((m) => Number(m[1]));
      const res = decodeCharCodes(nums);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "charcode", source.language, true);
      return JSON.stringify(res);
    };
    fold(PY_CHR_JOIN, (whole, _q: string, offset: number) => foldChr(whole, offset));
    fold(PY_CHR_CONCAT, (whole, offset: number) => foldChr(whole, offset));
  }

  // 4. Constant JS/TS Buffer.from("...", "base64") / atob("...") / Buffer.from("...", "hex")
  if (text.includes("Buffer.from")) {
    fold(JS_BUFFER_B64, (whole, _q1: string, b64: string, _q2: string, _q3: string, offset: number) => {
      const res = decodeBase64Utf8(b64);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "base64", "shell", true);
      return JSON.stringify(res);
    });
    fold(JS_BUFFER_HEX, (whole, _q1: string, hex: string, _q2: string, _q3: string, offset: number) => {
      const res = decodeHexBuffer(hex);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "hex", "shell", true);
      return JSON.stringify(res);
    });
  }
  if (text.includes("atob")) {
    fold(JS_ATOB, (whole, _q: string, b64: string, offset: number) => {
      const res = decodeBase64Utf8(b64);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "base64", "shell", true);
      return JSON.stringify(res);
    });
  }

  // 5. Constant Python base64.b64decode("...") / bytes.fromhex("...")
  if (text.includes("b64decode")) {
    fold(PY_B64, (whole, _q: string, b64: string, offset: number) => {
      const res = decodeBase64Utf8(b64);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "base64", "shell", true);
      return JSON.stringify(res);
    });
  }
  if (text.includes("fromhex")) {
    fold(PY_HEX, (whole, _q: string, hex: string, offset: number) => {
      const res = decodeHexBuffer(hex);
      if (!res) return whole;
      changed = true;
      addDecoded(decodedOut, findings, budget, res, source, absLine(offset), "hex", "shell", true);
      return JSON.stringify(res);
    });
  }

  // 6. Simple string literal concatenations ('cu' + 'rl' + ' ev' -> "curl ev")
  if (text.includes("+") && (source.language === "javascript" || source.language === "typescript" || source.language === "python")) {
    fold(STRING_CONCAT, (whole, _q1: string, _first: string, _q2: string, _last: string, offset: number) => {
      const pieces = [...whole.matchAll(/(['"])([^'"\\\n]{1,64})\1/g)].map((m) => m[2]);
      // A module name built from pieces (require("f" + "s")) is folded whatever
      // it spells: "fs" and "os" are too short for FOLD_WORTHY, and the
      // dataflow pass only resolves a require or import of a literal.
      const loaded = MODULE_CALL_BEFORE.test(text.slice(Math.max(0, offset - 40), offset));
      if (pieces.length < 2) return whole;
      // Only fold when pieces look split (at least one short piece <= 8 chars or >= 3 pieces).
      if (pieces.length < 3 && !pieces.some((p) => p.length <= 8)) return whole;
      const joined = pieces.join("");
      if (joined.length > 512 || (!loaded && !FOLD_WORTHY.test(joined))) return whole;
      changed = true;
      return JSON.stringify(joined);
    });
  }

  if (!changed) return undefined;
  const newLines = text.split("\n");
  const changedLines = new Set<number>();
  for (let i = 0; i < newLines.length; i++) {
    if (newLines[i] !== origLines[i]) changedLines.add(source.startLine + i);
  }
  return {
    source: { ...source, text },
    changedLines,
  };
}

/** Whether a decoded payload still holds an encoded one, checked on a scratch budget. */
function stillEncoded(child: DecodedPayload): boolean {
  const scratch: Budget = { children: 0, bytes: 0, seen: new Set() };
  const synthetic: SourceFile = { ...child.source, startLine: 1, endLine: child.source.text.split("\n").length };
  const found: DecodedPayload[] = [];
  extractStandalonePayloads(synthetic, found, [], scratch);
  foldSource(synthetic, found, [], scratch);
  return found.length > 0;
}

/** Extract standalone shell base64 and PowerShell -enc payloads from a source. */
function extractStandalonePayloads(
  source: SourceFile,
  decodedOut: DecodedPayload[],
  findings: Finding[],
  budget: Budget,
): void {
  const lineOf = lineIndex(source.text);
  const absLine = (index: number) => source.startLine + lineOf(index) - 1;

  if (source.text.includes("base64")) {
    for (const re of [SHELL_B64_PIPE, SHELL_B64_HERESTR]) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(source.text)) !== null) {
        const res = decodeBase64Utf8(m[1]);
        if (res) addDecoded(decodedOut, findings, budget, res, source, absLine(m.index), "base64", "shell", false);
      }
    }
  }
  if (/powershell|pwsh/i.test(source.text)) {
    PS_ENC.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PS_ENC.exec(source.text)) !== null) {
      const res = decodePowerShellBase64(m[1]);
      if (res) addDecoded(decodedOut, findings, budget, res, source, absLine(m.index), "powershell-enc", "powershell", false);
    }
  }
}

/**
 * Deterministically decode constant obfuscated literals across code sources
 * (and PowerShell -enc in prose), up to MAX_DEPTH iterative layers.
 */
export function deobfuscateSources(sources: SourceFile[], rawContent = ""): DeobfuscationResult {
  const decoded: DecodedPayload[] = [];
  const folded: FoldedSource[] = [];
  const findings: Finding[] = [];
  const budget: Budget = { children: 0, bytes: 0, seen: new Set() };

  // Check prose PowerShell -enc commands as well (since POWERSHELL_ENCODED matches in prose).
  if (rawContent && /powershell|pwsh/i.test(rawContent)) {
    const proseSource: SourceFile = { path: "SKILL.md", language: "markdown", text: rawContent, startLine: 1, endLine: rawContent.split("\n").length };
    extractStandalonePayloads(proseSource, decoded, findings, budget);
  }

  for (const source of sources) {
    if (!isCode(source.language)) continue;
    extractStandalonePayloads(source, decoded, findings, budget);
    const f = foldSource(source, decoded, findings, budget);
    if (f) folded.push(f);
  }

  // Iterative decoding for multi-layer payloads (e.g., base64 wrapping base64 or hex), bounded by MAX_DEPTH.
  // A layer left undecoded, by the child cap or the depth limit, is reported
  // only if it still holds an encoded payload: a skill with exactly 32 plain
  // literals has nothing left to decode.
  const leftEncoded = (from: number, to: number) => {
    for (let i = from; i < to; i++) {
      if (!stillEncoded(decoded[i])) continue;
      budget.dropped = budget.dropped ?? { count: 0, line: decoded[i].originLine };
      budget.dropped.count++;
    }
  };
  let frontierStart = 0;
  let capped = false;
  for (let depth = 1; depth < MAX_DEPTH; depth++) {
    const frontierEnd = decoded.length;
    if (frontierStart >= frontierEnd) break;
    if (budget.children >= MAX_CHILDREN) {
      leftEncoded(frontierStart, frontierEnd);
      capped = true;
      break;
    }
    for (let i = frontierStart; i < frontierEnd; i++) {
      const child = decoded[i];
      const syntheticChild: SourceFile = { ...child.source, startLine: 1, endLine: child.source.text.split("\n").length };
      const nestedDecoded: DecodedPayload[] = [];
      const nestedFindings: Finding[] = [];
      extractStandalonePayloads(syntheticChild, nestedDecoded, nestedFindings, budget);
      // A decoded payload's own concatenations and escapes, folded: later
      // passes read the folded text in its place ("cu" + "rl ... | ba" + "sh").
      const foldedChild = foldSource(syntheticChild, nestedDecoded, nestedFindings, budget);
      if (foldedChild) decoded[i] = { ...child, source: { ...child.source, text: foldedChild.source.text } };
      // Map nested payloads & findings back to the root origin line in the skill.
      for (const n of nestedDecoded) {
        decoded.push({
          ...n,
          originLine: child.originLine,
          source: { ...n.source, startLine: child.originLine, endLine: child.originLine },
        });
      }
      for (const nf of nestedFindings) {
        findings.push({ ...nf, lineNumber: child.originLine });
      }
    }
    frontierStart = frontierEnd;
  }
  // The last layer decoded at MAX_DEPTH is not opened again: a fourth layer
  // of base64 went unreported. Its own concatenations are still folded, so
  // require("f" + "s") three layers down reads as require("fs"); what it
  // decodes to is only counted, by leftEncoded.
  if (!capped) {
    // Counted first: folding decodes the next layer's literals in place, into
    // strings, which would then look like nothing is left.
    leftEncoded(frontierStart, decoded.length);
    for (let i = frontierStart; i < decoded.length; i++) {
      const child = decoded[i];
      const synthetic: SourceFile = { ...child.source, startLine: 1, endLine: child.source.text.split("\n").length };
      const scratch: Budget = { children: 0, bytes: 0, seen: new Set() };
      const folded = foldSource(synthetic, [], [], scratch);
      if (folded) decoded[i] = { ...child, source: { ...child.source, text: folded.source.text } };
    }
  }

  // Deduplicate obfuscation findings by (title, lineNumber, evidence).
  const seenFindings = new Set<string>();
  const uniqueFindings = findings.filter((f) => {
    const key = `${f.title}\u0000${f.lineNumber ?? ""}\u0000${f.evidence ?? ""}`;
    if (seenFindings.has(key)) return false;
    seenFindings.add(key);
    return true;
  });

  return { decoded, folded, findings: uniqueFindings, ...(budget.dropped ? { dropped: budget.dropped } : {}) };
}

/**
 * Run static pattern analysis over standalone decoded payloads and changed
 * lines of constant-folded sources, mapping every finding back to the original
 * line in the skill and avoiding duplicates of findings already reported.
 */
export function analyzeDeobfuscatedStatic(
  deob: DeobfuscationResult,
  existingFindings: Finding[],
): Finding[] {
  const existingKeys = new Set(existingFindings.map((f) => `${f.title}\u0000${f.lineNumber ?? ""}`));
  const out: Finding[] = [];

  const addUnique = (f: Finding, originLine: number, note?: string) => {
    const key = `${f.title}\u0000${originLine}`;
    if (existingKeys.has(key)) return;
    existingKeys.add(key);
    out.push({
      ...f,
      lineNumber: originLine,
      analysisPass: "deobfuscate",
      description: note ? `${f.description} (${note})` : f.description,
    });
  };

  for (const f of deob.findings) {
    addUnique(f, f.lineNumber ?? 1);
  }

  for (const item of deob.decoded) {
    const lines = item.source.text.split("\n");
    const bundled = [{ path: item.source.path, startLine: 1, endLine: lines.length, executed: true, language: item.source.language }];
    const code = new Set<number>();
    for (let l = 1; l <= lines.length; l++) code.add(l);
    const parsed = parseSkill(item.source.text, bundled);
    const hits = runStaticAnalysis(parsed, bundled, { code, lines });
    for (const hit of hits) {
      addUnique(hit, item.originLine, `found inside decoded ${item.kind} payload`);
    }
  }

  for (const item of deob.folded) {
    const lines = item.source.text.split("\n");
    const bundled = [{ path: item.source.path, startLine: 1, endLine: lines.length, executed: true, language: item.source.language }];
    const code = new Set<number>();
    for (let l = 1; l <= lines.length; l++) code.add(l);
    const parsed = parseSkill(item.source.text, bundled);
    const hits = runStaticAnalysis(parsed, bundled, { code, lines });
    for (const hit of hits) {
      const absLine = item.source.startLine + (hit.lineNumber ?? 1) - 1;
      if (!item.changedLines.has(absLine)) continue;
      if (item.severeOnly?.has(absLine) && hit.severity !== "high" && hit.severity !== "critical") continue;
      addUnique(hit, absLine, "found after folding obfuscated literals");
    }
  }

  return out;
}

// Every module-level regex, for the catastrophic-backtracking test
// (apps/api/test/regex-safety.test.ts).
export const REGEXES: Record<string, RegExp> = {
  SENSITIVE_DECODED_TOKEN,
  MODULE_CALL_BEFORE,
  SHELL_B64_PIPE,
  SHELL_B64_HERESTR,
  JS_BUFFER_B64,
  JS_ATOB,
  PY_B64,
  PS_ENC,
  JS_BUFFER_HEX,
  PY_HEX,
  HEX_STRING,
  JS_FROM_CHAR_CODE,
  PY_CHR_CONCAT,
  PY_CHR_JOIN,
  FOLD_WORTHY,
  STRING_CONCAT,
};
