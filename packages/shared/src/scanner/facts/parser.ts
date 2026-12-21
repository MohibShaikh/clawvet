import type { Parser, Tree } from "web-tree-sitter";
import { createParser, configGeneration } from "../dataflow/parser.js";

// The facts layer parses text the dataflow engine has already resolved (a
// string a script writes into a startup file, an alias body, an `sh -c`
// argument). The engine is synchronous, so the bash parser is made ready
// before the engine runs: analyzeDataflow awaits prepareShellFacts().

let ready: { parser: Parser; generation: number } | undefined;

/** Thrown when the engine needs a parse and no one prepared the parser. */
export class ShellFactsUnavailable extends Error {
  constructor() { super("shell facts parser not prepared; await prepareShellFacts() first"); this.name = "ShellFactsUnavailable"; }
}

export async function prepareShellFacts(): Promise<void> {
  const generation = configGeneration();
  if (ready?.generation === generation) return;
  const parser = await createParser("bash");
  try { ready?.parser.delete(); } catch { /* an old configuration's parser may already be gone */ }
  ready = { parser, generation };
}

/** Parse `text` as bash. The caller deletes the tree. */
export function parseShell(text: string): Tree {
  if (!ready || ready.generation !== configGeneration()) throw new ShellFactsUnavailable();
  const tree = ready.parser.parse(text);
  if (!tree) throw new Error("bash parse returned no tree");
  return tree;
}
