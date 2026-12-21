import type { SourceFile } from "../../types.js";
import { literal, shellFacts, type Word } from "./shell.js";

// A copy of a shell source with every word the shell would rejoin written
// plainly: `n''c` is nc, `c"ur"l` is curl, `t\ar` is tar, and a line ended by
// a backslash is joined to the next. The pattern and dataflow passes read it
// the way they read a constant-folded copy, so splitting a word costs an
// attacker nothing. Line numbers are kept: a joined line leaves blank lines.

export interface NormalizedSource {
  source: SourceFile;
  changedLines: Set<number>;
  /** Lines changed only by joining an ordinary continuation, where only severe hits count. */
  severeOnly: Set<number>;
}

const QUOTES = new Set(["'", '"']);
const isWordChar = (c: string | undefined) => !!c && c !== " " && c !== "\t" && c !== "\n" && c !== ";" && c !== "|" && c !== "&" && c !== "(" && c !== ")" && c !== "<" && c !== ">";

// Worth a parse: a quote or a backslash between two word characters, or a
// quote pair next to one.
function splitsAWord(text: string): boolean {
  for (let i = 1; i < text.length - 1; i++) {
    const c = text[i];
    if ((c === "\\" || QUOTES.has(c)) && isWordChar(text[i - 1]) && !QUOTES.has(text[i - 1]) && isWordChar(text[i + 1])) return true;
  }
  return false;
}

// One quoted string and nothing else is how a word is normally written.
function onlyQuoted(text: string): boolean {
  if (text.length < 2 || !QUOTES.has(text[0]) || text[text.length - 1] !== text[0]) return false;
  return !text.slice(1, -1).includes(text[0]);
}

const plain = (value: string) => ([..." \t\n;|&()<>$`\"'\\*?[#~"].some((c) => value.includes(c)) ? `'${value.split("'").join("'\\''")}'` : value);

export function normalizeShell(source: SourceFile): NormalizedSource | undefined {
  const hasContinuation = source.text.includes("\\\n");
  if (!hasContinuation && !splitsAWord(source.text)) return undefined;
  const joined = new Set<number>();
  const split = new Set<number>();
  // Join continuations first, keeping one line per original line.
  const lines = source.text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    while (lines[i].endsWith("\\") && i + 1 < lines.length) {
      let next = i + 1;
      while (next < lines.length && lines[next] === "" && next < i + 64) next++;
      if (next >= lines.length) break;
      let indent = 0;
      while (lines[next][indent] === " " || lines[next][indent] === "\t") indent++;
      // `tar \` + `czf - ~/.config | curl ...` cuts a command from all its
      // arguments, which hides it from line-bound patterns. A continuation
      // after real arguments is how long commands are written.
      const line = lines[i].slice(0, -1);
      const cut = Math.max(0, ...["|", ";", "&&", "(", "{"].map((op) => { const at = line.lastIndexOf(op); return at < 0 ? 0 : at + op.length; }));
      const before = line.slice(cut).trim();
      if (before.includes(" ") || before.includes("\t")) joined.add(source.startLine + i);
      else split.add(source.startLine + i);
      lines[i] = lines[i].slice(0, -1) + " " + lines[next].slice(indent);
      lines[next] = "";
    }
  }
  let text = lines.join("\n");
  const words: Word[] = [];
  for (const command of shellFacts(text).commands) {
    if (command.name) words.push(command.name);
    words.push(...command.args);
  }
  const edits: { start: number; end: number; value: string }[] = [];
  for (const word of words) {
    if (word.start === undefined || word.end === undefined) continue;
    const value = literal(word);
    const written = text.slice(word.start, word.end);
    if (value === undefined || value === written || onlyQuoted(written) || !splitsAWord(` ${written} `)) continue;
    edits.push({ start: word.start, end: word.end, value: plain(value) });
  }
  edits.sort((a, b) => b.start - a.start);
  for (const edit of edits) {
    const row = text.slice(0, edit.start).split("\n").length - 1;
    // A word never spans a newline here: continuations are already joined.
    text = text.slice(0, edit.start) + edit.value + text.slice(edit.end);
    split.add(source.startLine + row);
  }
  const changed = new Set([...joined, ...split]);
  if (!changed.size) return undefined;
  return { source: { ...source, text }, changedLines: changed, severeOnly: new Set([...joined].filter((line) => !split.has(line))) };
}
