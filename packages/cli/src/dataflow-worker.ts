import { parentPort } from "node:worker_threads";
import { analyzeDataflow } from "@clawvet/shared";

// The other end of parallel.ts.
parentPort?.on("message", ({ id, args }: { id: number; args: Parameters<typeof analyzeDataflow> }) => {
  analyzeDataflow(...args).then((found) => parentPort!.postMessage({ id, found }), () => parentPort!.postMessage({ id }));
});
