// Dedicated Web Worker for ClawVet Playground scanning and Tree-sitter WASM
// execution. Keeping parsing, regexes, and WASM compilation off the main thread
// eliminates >50 ms Long Tasks and keeps UI interactions responsive.
import { configureDataflowParser, getDataflowParserTimings, warmupDataflowRuntime } from "@clawvet/shared";
import type { DataflowParserTimingEvent, DataflowParserTimings, ScanResult } from "@clawvet/shared";
import { scanPlayground, type PlaygroundSource } from "./scan.js";
import { readWasmResources, type WasmResource } from "./perf.js";

export type WorkerRequest =
  | { type: "scan"; id: number; content: string; source: PlaygroundSource; timings?: boolean };

export type WorkerResponse =
  | { type: "timing"; event: DataflowParserTimingEvent }
  | { type: "result"; id: number; result: ScanResult; parserTimings: DataflowParserTimings; resources: WasmResource[] }
  | { type: "error"; id: number; message: string };

const base = self.location.href;
configureDataflowParser({
  locateWasm: () => new URL("./wasm/web-tree-sitter.wasm", base).href,
  resolveGrammar: (grammar) => new URL(`./grammars/tree-sitter-${grammar}.wasm`, base).href,
  onTiming: (event) => {
    self.postMessage({ type: "timing", event } satisfies WorkerResponse);
  },
});

// Start fetching and compiling web-tree-sitter.wasm immediately in the worker
// while the main thread finishes rendering the UI.
void warmupDataflowRuntime().catch(() => {});

self.addEventListener("message", (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data;
  if (!msg || msg.type !== "scan") return;
  void scanPlayground(msg.content, msg.source, { timings: msg.timings }).then(
    (result) => {
      const reply: WorkerResponse = {
        type: "result",
        id: msg.id,
        result,
        parserTimings: getDataflowParserTimings(),
        resources: readWasmResources(),
      };
      self.postMessage(reply);
    },
    (err) => {
      const reply: WorkerResponse = {
        type: "error",
        id: msg.id,
        message: err instanceof Error ? err.message : String(err),
      };
      self.postMessage(reply);
    },
  );
});
