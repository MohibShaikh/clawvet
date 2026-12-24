import { Worker } from "node:worker_threads";
import type { CheckResult, WorkerReply } from "./worker.js";

// `import { createChecker } from "clawvet"`: for apps that show skills. The scan
// runs in a worker thread, because on a large skill it holds its thread for
// seconds and that must not be the app's. This file loads nothing but Node's
// worker module, so importing it costs the app next to nothing.

export type { CheckResult };
export type { Outcome, OutcomeItem, OutcomeLevel, Place } from "./outcome.js";

/** not_a_skill: no SKILL.md there. timeout, crashed: nothing is known, so show it as not checked, never as clear. */
export type CheckErrorCode = "not_a_skill" | "timeout" | "crashed" | "closed";
export class CheckError extends Error {
  constructor(public readonly code: CheckErrorCode, message: string) { super(message); this.name = "CheckError"; }
}
export interface CheckerOptions {
  /** Per skill, once its scan starts. Default 30 seconds. */
  timeoutMs?: number;
  /** Scans at once. Each worker holds its own parsers. Default 1. */
  workers?: number;
  /** Results to remember. An unchanged skill is answered from here after its files are read and compared. 0 turns it off. Default 500. */
  remember?: number;
  /** Memory for each worker, in MB. A skill that needs more fails as "crashed" and leaves the app alone. Default 1024. */
  maxMemoryMb?: number;
}
export interface Checker {
  /** Check a skill folder, or its SKILL.md. Rejects with a CheckError. Never runs anything from the skill, writes no files but Node's compile cache, and uses no network. */
  check(path: string): Promise<CheckResult>;
  /** Load the scanner now, so the first check does not wait for it. */
  warm(): Promise<void>;
  /** Stop the workers. Checks still waiting reject with "closed". */
  close(): Promise<void>;
}

interface Cached { print: string; result: CheckResult }
// known: the cached result whose fingerprint went with this job. Another job can replace or evict it meanwhile.
interface Job { path?: string; known?: Cached; resolve: (value: CheckResult | undefined) => void; reject: (error: Error) => void }
interface Slot { worker: Worker; job?: Job; timer?: NodeJS.Timeout }

export function createChecker(options: CheckerOptions = {}): Checker {
  const { timeoutMs = 30_000, workers = 1, maxMemoryMb = 1024, remember = 500 } = options;
  if (!(timeoutMs > 0) || !Number.isInteger(workers) || workers < 1 || !(maxMemoryMb > 0) || !(remember >= 0)) throw new TypeError("createChecker: timeoutMs, workers and maxMemoryMb must be positive, and remember 0 or more");
  const slots = new Set<Slot>();
  const waiting: Job[] = [];
  const seen = new Map<string, Cached>();
  let closed = false;

  const finish = (slot: Slot) => {
    const { job } = slot;
    clearTimeout(slot.timer);
    slot.job = undefined;
    // An idle checker does not keep the app alive.
    slot.worker.unref();
    return job;
  };
  const drop = (slot: Slot, error: CheckError) => {
    if (!slots.delete(slot)) return;
    finish(slot)?.reject(error);
    void slot.worker.terminate();
    next();
  };
  const start = (): Slot => {
    // From source, in this repository's tests, the worker is TypeScript and needs a loader.
    const source = import.meta.url.endsWith(".ts");
    const file = new URL(source ? "./worker.ts" : "./worker.js", import.meta.url);
    const worker = new Worker(source ? `import("tsx/esm/api").then((tsx) => { tsx.register(); return import(${JSON.stringify(file.href)}); })` : file, {
      eval: source,
      // Nothing of the app's reaches the scan: not its environment, arguments or output.
      env: { CLAWVET_TELEMETRY: "off" }, argv: [], execArgv: [], stdout: true, stderr: true,
      resourceLimits: { maxOldGenerationSizeMb: maxMemoryMb },
    });
    const slot: Slot = { worker };
    slots.add(slot);
    worker.on("message", (reply: WorkerReply) => {
      const job = finish(slot);
      if (reply.ok && job?.path !== undefined) {
        const { print, result } = reply.same ? job.known ?? {} : reply;
        if (!result) { job.reject(new CheckError("crashed", "The scan ended without a result.")); next(); return; }
        seen.delete(job.path);
        if (print && result && remember) {
          seen.set(job.path, { print, result });
          if (seen.size > remember) seen.delete(seen.keys().next().value!);
        }
        // A copy: the app may change what it is given.
        job.resolve(structuredClone(result));
      } else if (reply.ok) job?.resolve(undefined);
      else job?.reject(new CheckError(reply.code, reply.message));
      next();
    });
    worker.on("error", (err) => drop(slot, new CheckError("crashed", `The scan crashed: ${err.message}`)));
    worker.on("exit", () => drop(slot, new CheckError("crashed", "The scan ended without an answer.")));
    return slot;
  };
  const next = () => {
    while (!closed && waiting.length) {
      let slot = [...slots].find((s) => !s.job);
      if (!slot && slots.size < workers) {
        try { slot = start(); } catch (err) {
          // Out of threads or memory. A busy worker can take the queue later; with none, nothing will.
          if (slots.size) return;
          const error = new CheckError("crashed", `The scan could not start: ${(err as Error).message}`);
          for (const job of waiting.splice(0)) job.reject(error);
          return;
        }
      }
      if (!slot) return;
      const job = waiting.shift()!;
      slot.job = job;
      slot.worker.ref();
      slot.timer = setTimeout(() => drop(slot, new CheckError("timeout", `The scan took longer than ${timeoutMs} ms.`)), timeoutMs);
      job.known = job.path === undefined ? undefined : seen.get(job.path);
      slot.worker.postMessage({ path: job.path, known: job.known?.print });
    }
  };
  const run = (path?: string) => new Promise<CheckResult | undefined>((resolve, reject) => {
    if (closed) return reject(new CheckError("closed", "This checker was closed."));
    waiting.push({ path, resolve, reject });
    next();
  });
  return {
    check: async (path) => {
      if (typeof path !== "string" || !path) throw new TypeError("check: path must be a string");
      return (await run(path))!;
    },
    warm: async () => { await run(); },
    close: async () => {
      closed = true;
      const error = new CheckError("closed", "This checker was closed.");
      for (const job of waiting.splice(0)) job.reject(error);
      await Promise.all([...slots].map((slot) => { slots.delete(slot); finish(slot)?.reject(error); return slot.worker.terminate(); }));
    },
  };
}
