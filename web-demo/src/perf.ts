// Performance metrics for the playground, exposed as window.__clawvetPerf for
// DevTools, Lighthouse and Playwright. No DOM here: app.ts renders the panel.
// Every browser API is feature-checked, so an unsupported entry type leaves
// its block at `supported: false` instead of throwing.
import type { DataflowParserTimingEvent, DataflowParserTimings, ScanTimings } from "@clawvet/shared";

export interface WasmResource {
  /** "web-tree-sitter" or a grammar name. */
  name: string;
  /** Resource Timing duration: request start to last byte, ms. */
  fetchMs: number;
  transferBytes: number;
  /** network: bytes came over the wire; http-cache: served with no transfer; unknown: timing data unavailable. */
  source: "network" | "http-cache" | "unknown";
}

export interface ScanRecord {
  /** performance.now() when the scan finished. */
  at: number;
  /** What the user waited for, measured around the scan call. */
  elapsedMs: number;
  timings?: ScanTimings;
}

export interface ClawvetPerf {
  /** Where scanning runs: off the main thread in a Web Worker, or main-thread fallback. */
  mode: "worker" | "main-thread";
  wasm: {
    /** Parser.init: fetch and compile of web-tree-sitter.wasm, ms. */
    initMs?: number;
    /** Per grammar: fetch and compile on first use, ms, and how many parsers reused it. */
    grammars: Record<string, { loadMs: number; reuses: number }>;
    events: DataflowParserTimingEvent[];
    resources: WasmResource[];
  };
  scans: ScanRecord[];
  lastScan?: ScanRecord;
  longTasks: { supported: boolean; count: number; maxMs: number; totalBlockingMs: number };
  /** Event Timing. worstMs is the slowest interaction so far, the INP of a short session. */
  interactions: { supported: boolean; count: number; worstMs: number; worstType?: string };
}

const MAX_SCANS = 20;
const MAX_EVENTS = 50;

export const perf: ClawvetPerf = {
  mode: "worker",
  wasm: { grammars: {}, events: [], resources: [] },
  scans: [],
  longTasks: { supported: false, count: 0, maxMs: 0, totalBlockingMs: 0 },
  interactions: { supported: false, count: 0, worstMs: 0 },
};

let onChange: (() => void) | undefined;
/** One listener, called after any metric changes. */
export function onPerfChange(listener: () => void): void { onChange = listener; }
const changed = () => { try { onChange?.(); } catch { /* the panel must not break collection */ } };

export function setPerfMode(mode: ClawvetPerf["mode"]): void {
  perf.mode = mode;
  changed();
}

/** configureDataflowParser's onTiming hook (or forwarded from the scan worker). */
export function recordParserEvent(event: DataflowParserTimingEvent): void {
  perf.wasm.events.push({ ...event });
  if (perf.wasm.events.length > MAX_EVENTS) perf.wasm.events.shift();
  if (event.ok) {
    if (event.kind === "init") perf.wasm.initMs = event.ms;
    else if (event.grammar && !perf.wasm.grammars[event.grammar]) {
      perf.wasm.grammars[event.grammar] = { loadMs: event.ms, reuses: 0 };
    }
  }
  changed();
}

/** The tree-sitter WASM files this realm (window or worker) has fetched, from Resource Timing. */
export function readWasmResources(): WasmResource[] {
  if (typeof performance === "undefined" || typeof performance.getEntriesByType !== "function") return [];
  const out: WasmResource[] = [];
  for (const entry of performance.getEntriesByType("resource") as PerformanceResourceTiming[]) {
    const m = /\/(?:wasm\/(web-tree-sitter)|grammars\/tree-sitter-([a-z-]+))\.wasm(?:$|[?#])/.exec(entry.name);
    if (!m) continue;
    const transfer = entry.transferSize ?? 0;
    out.push({
      name: m[1] ?? m[2],
      fetchMs: entry.duration,
      transferBytes: transfer,
      source: transfer > 0 ? "network" : (entry.decodedBodySize ?? 0) > 0 ? "http-cache" : "unknown",
    });
  }
  return out;
}

export function recordScan(
  elapsedMs: number,
  timings: ScanTimings | undefined,
  parserTimings?: DataflowParserTimings,
  resources?: WasmResource[],
): void {
  const record: ScanRecord = { at: performance.now(), elapsedMs, ...(timings ? { timings } : {}) };
  perf.scans.push(record);
  if (perf.scans.length > MAX_SCANS) perf.scans.shift();
  perf.lastScan = record;
  if (parserTimings) {
    perf.wasm.initMs = parserTimings.initMs;
    perf.wasm.grammars = parserTimings.grammars;
  }
  const fetched = resources?.length ? resources : readWasmResources();
  if (fetched.length) perf.wasm.resources = fetched;
  changed();
}

function supports(type: string): boolean {
  try {
    return typeof PerformanceObserver !== "undefined" && (PerformanceObserver.supportedEntryTypes ?? []).includes(type);
  } catch { return false; }
}

/** Start the long-task and interaction observers and publish window.__clawvetPerf. Safe to call once in any browser. */
export function startPerfObservers(): void {
  if (supports("longtask")) {
    try {
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const lt = perf.longTasks;
          lt.count++;
          lt.maxMs = Math.max(lt.maxMs, entry.duration);
          // Total blocking time: the part of each long task past 50 ms.
          lt.totalBlockingMs += Math.max(0, entry.duration - 50);
        }
        changed();
      }).observe({ type: "longtask", buffered: true });
      perf.longTasks.supported = true;
    } catch { /* leave supported: false */ }
  }
  if (supports("event")) {
    try {
      const seen = new Set<number>();
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries() as (PerformanceEventTiming & { interactionId?: number })[]) {
          // Only discrete interactions (click, key, tap) carry an interactionId.
          const id = entry.interactionId ?? 0;
          if (!id) continue;
          if (!seen.has(id)) { seen.add(id); perf.interactions.count++; }
          if (entry.duration > perf.interactions.worstMs) {
            perf.interactions.worstMs = entry.duration;
            perf.interactions.worstType = entry.name;
          }
        }
        changed();
      }).observe({ type: "event", buffered: true, durationThreshold: 16 } as PerformanceObserverInit);
      perf.interactions.supported = true;
    } catch { /* leave supported: false */ }
  }
  try {
    (window as unknown as { __clawvetPerf: ClawvetPerf }).__clawvetPerf = perf;
  } catch { /* a locked-down window still scans */ }
}
