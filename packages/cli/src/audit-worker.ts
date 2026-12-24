import * as nodeModule from "node:module";
import { parentPort } from "node:worker_threads";
import type { AuditTarget } from "./skill-dirs.js";

// The other end of audit-pool.ts. No answer means the main thread scans it.
try { nodeModule.enableCompileCache?.(); } catch { /* slower to load, nothing else */ }
const scanners = import("./audit-scanners.js");
scanners.catch(() => {});

parentPort?.on("message", (target: AuditTarget) => {
  scanners.then(({ scanAuditTarget }) => scanAuditTarget(target)).then((entry) => parentPort!.postMessage(entry)).catch(() => parentPort!.postMessage(undefined));
});
