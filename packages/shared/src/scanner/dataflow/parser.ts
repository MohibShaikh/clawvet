import { Parser, Language, LANGUAGE_VERSION, MIN_COMPATIBLE_VERSION } from "web-tree-sitter";

export interface DataflowParserConfig {
  /** Return URL or filesystem path for `tree-sitter-<grammar>.wasm`. */
  resolveGrammar?: (grammar: string) => string | Promise<string>;
  /** Emscripten locateFile hook for `web-tree-sitter.wasm` in browser builds. */
  locateWasm?: (scriptName: string, scriptDirectory: string) => string;
  /** Called once per completed WASM load: the runtime init, then each grammar's first load. */
  onTiming?: (event: DataflowParserTimingEvent) => void;
}

/** One WASM load, in milliseconds from performance.now(). */
export interface DataflowParserTimingEvent {
  /** "init": Parser.init, which fetches and compiles web-tree-sitter.wasm. "grammar": one tree-sitter-<grammar>.wasm. */
  kind: "init" | "grammar";
  grammar?: string;
  ms: number;
  ok: boolean;
}

/**
 * WASM load costs since the last configureDataflowParser call (or process
 * start). Loads are memoized, so each figure is the cold cost; `reuses` counts
 * the parsers that got an already-loaded grammar for free.
 */
export interface DataflowParserTimings {
  /** Parser.init; undefined until it has succeeded once. */
  initMs?: number;
  grammars: Record<string, { loadMs: number; reuses: number }>;
}

let initialized: Promise<void> | undefined;
let config: DataflowParserConfig = {};
const languages = new Map<string, Promise<Language>>();
const parserPool = new Map<string, Parser[]>();
// Bumped by configureDataflowParser. A parser acquired before a reconfigure is
// deleted on release, never pooled: it belongs to the old configuration.
let generation = 0;
const parserGeneration = new WeakMap<Parser, number>();
let resolvedGrammarDir: string | undefined;
let timings: DataflowParserTimings = { grammars: {} };

// Taken at import: when a test replaces Language.load, grammars go through it.
const originalLanguageLoad = Language.load;
const MAX_POOLED_PARSERS = 4;

function clearPool(): void {
  for (const list of parserPool.values()) {
    for (const p of list) {
      try { p.delete(); } catch { /* ignore already-deleted parser */ }
    }
  }
  parserPool.clear();
}

function record(event: DataflowParserTimingEvent): void {
  if (event.ok) {
    if (event.kind === "init") timings.initMs = event.ms;
    else if (event.grammar) timings.grammars[event.grammar] = { loadMs: event.ms, reuses: 0 };
  }
  try { config.onTiming?.(event); } catch { /* A host's timing hook must not break a scan. */ }
}

/** A copy of the WASM load timings, safe to keep or serialize. */
export function getDataflowParserTimings(): DataflowParserTimings {
  const grammars: DataflowParserTimings["grammars"] = {};
  for (const [name, entry] of Object.entries(timings.grammars)) grammars[name] = { ...entry };
  return { ...(timings.initMs === undefined ? {} : { initMs: timings.initMs }), grammars };
}

/**
 * Configure WASM loading paths for non-Node hosts (such as static browser
 * bundles). Calling this clears any cached language promises.
 */
export function configureDataflowParser(next: DataflowParserConfig): void {
  config = { ...next };
  generation++;
  clearPool();
  languages.clear();
  initialized = undefined;
  resolvedGrammarDir = undefined;
  timings = { grammars: {} };
}

/** Bumped by every configureDataflowParser call; a parser made before it belongs to the old configuration. */
export function configGeneration(): number {
  return generation;
}

export async function grammarPath(grammar: string): Promise<string> {
  if (!/^[a-z-]+$/.test(grammar)) throw new Error("Invalid grammar name");
  if (config.resolveGrammar) {
    return await config.resolveGrammar(grammar);
  }
  const name = `tree-sitter-${grammar}.wasm`;
  // Dynamic Node imports keep this module bundleable for browsers when
  // `configureDataflowParser` supplies URL resolvers.
  const [{ access }, { fileURLToPath }] = await Promise.all([
    import("node:fs/promises"),
    import("node:url"),
  ]);
  if (resolvedGrammarDir) {
    const candidate = `${resolvedGrammarDir}${name}`;
    try { await access(candidate); return candidate; } catch { /* Fall through to probe layouts. */ }
  }
  // Source, shared tsc output, then the self-contained CLI dist layout.
  for (const relative of ["../../../grammars/", "../../../../grammars/", "./grammars/"]) {
    const dir = fileURLToPath(new URL(relative, import.meta.url));
    const path = `${dir}${name}`;
    try { await access(path); resolvedGrammarDir = dir; return path; } catch { /* Try the next package layout. */ }
  }
  throw new Error(`Dataflow grammar unavailable: ${name}`);
}

async function loadGrammarWasm(path: string): Promise<Language> {
  // Language.load compiles with async WebAssembly.compile, which queues behind
  // V8's background tier-up of the grammar loaded before it: loading javascript
  // right after bash stalled 600-900 ms in benchmarks/ci-bench.mjs. A
  // synchronous WebAssembly.Module compiles on this thread with no queue.
  // Browsers allow that only off the main thread, so the main thread keeps
  // Language.load.
  const node = Boolean(globalThis.process?.versions?.node);
  const worker = typeof (globalThis as { WorkerGlobalScope?: unknown }).WorkerGlobalScope !== "undefined";
  if (Language.load !== originalLanguageLoad || (!node && !worker)) return Language.load(path);
  let bytes: Uint8Array | ArrayBuffer;
  if (node) bytes = await (await import("node:fs/promises")).readFile(path);
  else {
    const response = await fetch(path);
    if (!response.ok) throw new Error(`Language.load failed with status ${response.status}`);
    bytes = await response.arrayBuffer();
  }
  // This package compiles without DOM types, which declare WebAssembly.
  type WasmModule = Parameters<typeof Language.loadSync>[0];
  const wasm = (globalThis as unknown as { WebAssembly: { Module: new (bytes: Uint8Array | ArrayBuffer) => WasmModule } }).WebAssembly;
  return Language.loadSync(new wasm.Module(bytes));
}

async function ensureInitialized(): Promise<void> {
  if (!initialized) {
    const initOpts = config.locateWasm ? { locateFile: config.locateWasm } : undefined;
    const started = performance.now();
    initialized = Parser.init(initOpts).then(() => {
      record({ kind: "init", ms: performance.now() - started, ok: true });
    }, (err) => {
      initialized = undefined;
      record({ kind: "init", ms: performance.now() - started, ok: false });
      throw err;
    });
  }
  await initialized;
}

/** Eagerly initialize `web-tree-sitter.wasm` before the first scan arrives. */
export function warmupDataflowRuntime(): Promise<void> {
  return ensureInitialized();
}

async function loadLanguage(grammar: string): Promise<Language> {
  await ensureInitialized();
  let loading = languages.get(grammar);
  if (!loading) {
    const started = performance.now();
    loading = grammarPath(grammar).then((path) => loadGrammarWasm(path)).then((language) => {
      if (language.abiVersion < MIN_COMPATIBLE_VERSION || language.abiVersion > LANGUAGE_VERSION) {
        throw new Error(`Unsupported dataflow grammar ABI: ${language.abiVersion}`);
      }
      record({ kind: "grammar", grammar, ms: performance.now() - started, ok: true });
      return language;
    }).catch((err) => {
      if (languages.get(grammar) === loading) languages.delete(grammar);
      record({ kind: "grammar", grammar, ms: performance.now() - started, ok: false });
      throw err;
    });
    languages.set(grammar, loading);
  } else {
    const entry = timings.grammars[grammar];
    if (entry) entry.reuses++;
  }
  return loading;
}

export async function createParser(grammar: string): Promise<Parser> {
  const language = await loadLanguage(grammar);
  const parser = new Parser();
  parser.setLanguage(language);
  return parser;
}

/**
 * Borrow a parser bound to `grammar` from the pool, so each fenced block does
 * not allocate and free a WASM parser. Give it back with `releaseParser`.
 */
export async function acquireParser(grammar: string): Promise<Parser> {
  const current = generation;
  let parser = parserPool.get(grammar)?.pop();
  if (parser) {
    const entry = timings.grammars[grammar];
    if (entry) entry.reuses++;
  } else {
    parser = await createParser(grammar);
  }
  parserGeneration.set(parser, current);
  return parser;
}

export function releaseParser(grammar: string, parser: Parser): void {
  const list = parserPool.get(grammar) ?? [];
  if (parserGeneration.get(parser) !== generation || list.length >= MAX_POOLED_PARSERS) {
    parser.delete();
    return;
  }
  parser.reset();
  list.push(parser);
  parserPool.set(grammar, list);
}
