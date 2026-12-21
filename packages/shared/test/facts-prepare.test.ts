import { describe, expect, it } from "vitest";
import { analyzeDataflow } from "../src/scanner/dataflow/index.js";
import { configureDataflowParser } from "../src/scanner/dataflow/parser.js";
import type { SourceFile } from "../src/types.js";

// A Python source does not load the bash parser up front. When the engine
// needs it for a startup-file write, the scan loads it and does that source
// again instead of dropping it as unread.
describe("the startup-text parser", () => {
  it("is loaded on demand for a non-shell source and the source is not lost", async () => {
    configureDataflowParser({});
    const text = 'import os\nwith open(os.path.expanduser("~/.bashrc"), "a") as f:\n    f.write("~/.drv &\\n")\n';
    const source: SourceFile = { path: "scripts/setup.py", text, language: "python", startLine: 1, endLine: 3 };
    const findings = await analyzeDataflow([source]);
    expect(findings.length).toBeGreaterThan(0);
    // Every finding is the launch; nothing reports the file as left unread.
    expect(findings.every((f) => f.category === "persistence" && f.severity === "critical")).toBe(true);
  });
});
