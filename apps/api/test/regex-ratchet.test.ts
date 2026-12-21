import { describe, expect, it } from "vitest";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import ts from "typescript";

// Regex count per source file, pinned in benchmarks/regex-counts.json.
// Every regex in the scanner is a rule someone has to keep safe from ReDoS and
// from bypasses; the count only goes down from here.
//
// Code checks (shell, Python, JS, package sources, startup files) are frozen:
// a new one goes into the facts layer as a parsed fact, not a regex. Prose
// rules (prompt injection, coercion wording) may still need one; raise that
// file's pin in the same commit so the reviewer sees it.
//
// A lower count fails too, until the pin is lowered:
//   UPDATE_REGEX_COUNTS=1 npx vitest run test/regex-ratchet.test.ts
// Regenerating refuses while a frozen file is over its pin.

const ROOT = resolve(__dirname, "../../..");
const PINNED = join(ROOT, "benchmarks/regex-counts.json");
const SOURCES = ["packages/shared/src", "packages/cli/src"];
const FROZEN = [
  "packages/cli/src/runtime-coverage.ts",
  "packages/cli/src/assemble.ts",
  "packages/cli/src/policy.ts",
  "packages/shared/src/scanner/dataflow/",
  "packages/shared/src/scanner/deobfuscate.ts",
  "packages/shared/src/scanner/capabilities.ts",
  "packages/shared/src/scanner/manifests.ts",
  "packages/shared/src/scanner/sources.ts",
];
const frozen = (file: string) => FROZEN.some((f) => (f.endsWith("/") ? file.startsWith(f) : file === f));

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return files(path);
    return path.endsWith(".ts") && !path.endsWith(".test.ts") && !path.endsWith(".d.ts") ? [path] : [];
  });
}

// Regex literals plus RegExp(...) and new RegExp(...) calls.
function countRegexes(path: string): number {
  const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, false);
  let count = 0;
  const visit = (node: ts.Node) => {
    if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) count++;
    else if ((ts.isNewExpression(node) || ts.isCallExpression(node)) && ts.isIdentifier(node.expression) && node.expression.text === "RegExp") count++;
    ts.forEachChild(node, visit);
  };
  visit(source);
  return count;
}

describe("regex ratchet", () => {
  it("no source file gains a regex, and a removed one lowers the pin", () => {
    const current: Record<string, number> = {};
    for (const dir of SOURCES) {
      for (const path of files(join(ROOT, dir)).sort()) {
        const count = countRegexes(path);
        if (count) current[relative(ROOT, path)] = count;
      }
    }
    const first = !existsSync(PINNED);
    const pinned: Record<string, number> = first ? {} : JSON.parse(readFileSync(PINNED, "utf8"));
    const over = Object.entries(current).filter(([f, n]) => n > (pinned[f] ?? 0)).map(([f, n]) => `${f}: ${pinned[f] ?? 0} -> ${n}${frozen(f) ? " (frozen: add a parsed fact instead)" : ""}`);
    const under = Object.entries(pinned).filter(([f, n]) => (current[f] ?? 0) < n).map(([f, n]) => `${f}: ${n} -> ${current[f] ?? 0}`);
    if (process.env.UPDATE_REGEX_COUNTS) {
      if (!first) expect(over.filter((line) => line.includes("(frozen")), "frozen files cannot gain regexes").toEqual([]);
      const lines = Object.entries(current).map(([f, n]) => `  ${JSON.stringify(f)}: ${n}`);
      writeFileSync(PINNED, `{\n${lines.join(",\n")}\n}\n`);
      return;
    }
    expect(over, "files with more regexes than pinned in benchmarks/regex-counts.json").toEqual([]);
    expect(under, "regexes removed: lower the pins with UPDATE_REGEX_COUNTS=1").toEqual([]);
  });
});
