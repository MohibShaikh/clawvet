import type { Parser, Tree } from "web-tree-sitter";
import { configGeneration, createParser } from "../dataflow/parser.js";

// The facts layer parses text that synchronous code needs read: a string the
// dataflow engine saw written into a startup file, or a script the CLI's
// coverage pass inspects while assembling a skill. Loading a grammar is
// asynchronous, so callers prepare the grammars first (prepareFacts) and the
// parse itself is synchronous. Two scans in one process never share a parser
// at the same moment, and nested parses run one after another.

export type FactsGrammar = "bash" | "python" | "javascript" | "typescript";
export const ALL_GRAMMARS: readonly FactsGrammar[] = ["bash", "python", "javascript", "typescript"];

const ready = new Map<FactsGrammar, { parser: Parser; generation: number }>();
const loading = new Map<FactsGrammar, { promise: Promise<void>; generation: number }>();

/** Thrown when a parse is needed and no one prepared that grammar. */
export class ShellFactsUnavailable extends Error {
  constructor(grammar: FactsGrammar = "bash") { super(`${grammar} facts parser not prepared; await prepareFacts() first`); this.name = "ShellFactsUnavailable"; }
}

function prepareOne(grammar: FactsGrammar): Promise<void> {
  const generation = configGeneration();
  if (ready.get(grammar)?.generation === generation) return Promise.resolve();
  // Concurrent callers for one configuration share one load.
  const pending = loading.get(grammar);
  if (pending?.generation === generation) return pending.promise;
  const promise = createParser(grammar).then((parser) => {
    // configureDataflowParser ran while this loaded: the parser belongs to
    // the old configuration, and the caller tries again under the new one.
    if (configGeneration() !== generation) { parser.delete(); return prepareOne(grammar); }
    const old = ready.get(grammar);
    ready.set(grammar, { parser, generation });
    try { old?.parser.delete(); } catch { /* an old configuration's parser may already be gone */ }
  }).finally(() => { if (loading.get(grammar)?.promise === promise) loading.delete(grammar); });
  loading.set(grammar, { promise, generation });
  return promise;
}

/** Make the named grammars (all by default) ready for synchronous parsing. */
export async function prepareFacts(grammars: readonly FactsGrammar[] = ALL_GRAMMARS): Promise<void> {
  await Promise.all(grammars.map(prepareOne));
}

export function prepareShellFacts(): Promise<void> {
  return prepareFacts(["bash"]);
}

export function factsReady(grammar: FactsGrammar): boolean {
  return ready.get(grammar)?.generation === configGeneration();
}

/** Parse `text` with a prepared grammar. The caller deletes the tree. */
export function parseWith(grammar: FactsGrammar, text: string): Tree {
  const entry = ready.get(grammar);
  if (!entry || entry.generation !== configGeneration()) throw new ShellFactsUnavailable(grammar);
  const tree = entry.parser.parse(text);
  if (!tree) throw new Error(`${grammar} parse returned no tree`);
  return tree;
}

/** Parse `text` as bash. The caller deletes the tree. */
export function parseShell(text: string): Tree {
  return parseWith("bash", text);
}
