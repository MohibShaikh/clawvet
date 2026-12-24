import { availableParallelism } from "node:os";
import { scanAuditTarget, type AuditScanEntry } from "./audit-scanners.js";
import { openWorker } from "./parallel.js";
import type { AuditTarget } from "./skill-dirs.js";

// One skill does not depend on another, so a folder of them is shared between
// threads. The answers are the same ones in the same order: whatever a thread
// did not answer, because it crashed or could not start, is scanned here.

// Below this, starting the threads takes longer than they save.
const WORTH_IT = 8;
const MAX_THREADS = 6;

export async function scanAuditTargets(targets: AuditTarget[], threads = Math.min(MAX_THREADS, availableParallelism() - 1, Math.ceil(targets.length / 4))): Promise<AuditScanEntry[]> {
  const entries: (AuditScanEntry | undefined)[] = targets.map(() => undefined);
  let next = 0;
  const thread = async () => {
    let worker: ReturnType<typeof openWorker>;
    try { worker = openWorker("audit-worker"); } catch { return; }
    let answer: (entry?: AuditScanEntry) => void = () => {};
    let gone = false;
    worker.on("message", (entry?: AuditScanEntry) => answer(entry));
    worker.on("error", () => {});
    worker.on("exit", () => { gone = true; answer(); });
    while (!gone && next < targets.length) {
      const n = next++;
      entries[n] = await new Promise<AuditScanEntry | undefined>((resolve) => {
        answer = resolve;
        try { worker.postMessage(targets[n]); } catch { resolve(undefined); }
      });
    }
    await worker.terminate();
  };
  if (targets.length >= WORTH_IT && threads > 1) await Promise.all(Array.from({ length: threads }, thread));
  for (const [n, target] of targets.entries()) entries[n] ??= await scanAuditTarget(target);
  return entries as AuditScanEntry[];
}
