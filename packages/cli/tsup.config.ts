import { cp, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/client.ts", "src/worker.ts", "src/dataflow-worker.ts", "src/audit-worker.ts"],
  format: ["esm"],
  target: "node22",
  outDir: "dist",
  clean: true,
  splitting: true,
  // Whitespace and syntax only: identifiers stay readable in stack traces and
  // for anyone auditing what a security tool ships.
  minifyWhitespace: true,
  minifySyntax: true,
  sourcemap: true,
  dts: true,
  banner: {
    // Every chunk gets this: bundled CommonJS (commander) calls require. The
    // shebang comes from src/index.ts, so only the entry has one.
    js: 'import{createRequire as __clawvetCR}from"node:module";const require=__clawvetCR(import.meta.url);',
  },
  noExternal: ["@clawvet/shared", "commander", "chalk", "yaml", "fastest-levenshtein", "smol-toml"],
  external: ["web-tree-sitter"],
  async onSuccess() {
    await cp(fileURLToPath(new URL("./src/hook.sh", import.meta.url)), fileURLToPath(new URL("./dist/hook.sh", import.meta.url)));
    const target = fileURLToPath(new URL("./dist/grammars/", import.meta.url));
    await mkdir(target, { recursive: true });
    await cp(fileURLToPath(new URL("../shared/grammars/", import.meta.url)), target, { recursive: true });
  },
});
