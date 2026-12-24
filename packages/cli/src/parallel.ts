import { Worker, resourceLimits } from "node:worker_threads";
import type { Finding, ScanOptions } from "@clawvet/shared";

// On a large skill the dataflow pass takes as long as everything after the
// files are read, and neither needs the other's answer, so it gets a thread of
// its own. The findings are the same ones: any trouble here gives undefined,
// and the scan then runs the pass itself. Splitting it further, over three
// threads, was measured: 5% faster again, for twice the threads and code.

// Below this, copying the text and waking a thread costs more than it saves.
const LARGE = 150_000;
// The pass stops at a step count, which gives one answer on any machine, and at
// a clock limit in case the machine stalls. Sharing the machine with the rest
// of the scan makes it slower by the clock, so that limit is wider here. The
// checker's own time limit still holds.
const WALL_MS = 15_000;
// Holds the process open only while a pass is running.
let helper: Worker | undefined;
let last = 0;
const waiting = new Map<number, (found: Finding[] | undefined) => void>();

export function openWorker(name: "dataflow-worker" | "audit-worker"): Worker {
  // From source, in this repository's tests, the worker is TypeScript and needs a loader.
  const source = import.meta.url.endsWith(".ts");
  const file = new URL(`./${name}.${source ? "ts" : "js"}`, import.meta.url);
  const heap = resourceLimits.maxOldGenerationSizeMb;
  return new Worker(source ? `import("tsx/esm/api").then((tsx) => { tsx.register(); return import(${JSON.stringify(file.href)}); })` : file, {
    eval: source, execArgv: [], ...(heap ? { resourceLimits: { maxOldGenerationSizeMb: heap } } : {}),
  });
}

function start(): Worker {
  const worker = openWorker("dataflow-worker");
  const stop = () => {
    if (helper !== worker) return;
    helper = undefined;
    for (const done of waiting.values()) done(undefined);
    waiting.clear();
  };
  worker.on("message", ({ id, found }: { id: number; found?: Finding[] }) => {
    const done = waiting.get(id);
    waiting.delete(id);
    if (!waiting.size) worker.unref();
    done?.(found);
  });
  worker.on("error", stop);
  worker.on("exit", stop);
  return worker;
}

export const dataflowElsewhere: NonNullable<ScanOptions["dataflowElsewhere"]> = (sources, options) => {
  if (sources.reduce((size, source) => size + source.text.length, 0) < LARGE) return undefined;
  return new Promise((resolve) => {
    const id = ++last;
    waiting.set(id, resolve);
    try { (helper ??= start()).postMessage({ id, args: [sources, { ...options, budgetMs: options?.budgetMs ?? WALL_MS }] }); helper.ref(); }
    catch { waiting.delete(id); resolve(undefined); }
  });
};
