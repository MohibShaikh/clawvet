import type { Parser, Tree } from "web-tree-sitter";
import { configGeneration, createParser } from "../dataflow/parser.js";

// The facts layer parses text the dataflow engine has already resolved (a
// string a script writes into a startup file, an alias body, an `sh -c`
// argument). The engine is synchronous, so the bash parser is made ready
// before the engine needs it: analyzeDataflow awaits prepareShellFacts().
// Parsing is synchronous too, so nested parses run one after another and two
// scans in one process never share the parser at the same moment.

let ready: { parser: Parser; generation: number } | undefined;
let loading: { promise: Promise<void>; generation: number } | undefined;

/** Thrown when the engine needs a parse and no one prepared the parser. */
export class ShellFactsUnavailable extends Error {
  constructor() { super("shell facts parser not prepared; await prepareShellFacts() first"); this.name = "ShellFactsUnavailable"; }
}

export function prepareShellFacts(): Promise<void> {
  const generation = configGeneration();
  if (ready?.generation === generation) return Promise.resolve();
  // Concurrent callers for one configuration share one load.
  if (loading?.generation === generation) return loading.promise;
  const promise = createParser("bash").then((parser) => {
    // configureDataflowParser ran while this loaded: the parser belongs to
    // the old configuration, and the caller tries again under the new one.
    if (configGeneration() !== generation) { parser.delete(); return prepareShellFacts(); }
    const old = ready;
    ready = { parser, generation };
    try { old?.parser.delete(); } catch { /* an old configuration's parser may already be gone */ }
  }).finally(() => { if (loading?.promise === promise) loading = undefined; });
  loading = { promise, generation };
  return promise;
}

/** True when prepareShellFacts() has finished for the current parser configuration. */
export function shellFactsReady(): boolean {
  return ready?.generation === configGeneration();
}

/** Parse `text` as bash. The caller deletes the tree. */
export function parseShell(text: string): Tree {
  if (!ready || ready.generation !== configGeneration()) throw new ShellFactsUnavailable();
  const tree = ready.parser.parse(text);
  if (!tree) throw new Error("bash parse returned no tree");
  return tree;
}
