import { afterAll, describe, expect, it, vi } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import type { Finding } from "@clawvet/shared";
import { scanCommand } from "../../../packages/cli/src/commands/scan.js";
import { scanPlayground } from "../../../web-demo/src/scan.js";
import { resolveClawHubSkill } from "../../../web-demo/src/github-url.js";

// The playground (clawvet.vercel.app) runs @clawvet/shared in the browser. This
// feeds every committed fixture through its scan entry point and through the
// CLI's local scan path, and checks they agree.
//
// Intentional differences, asserted below:
// 1. The browser scans one file's text. It has no filesystem, so it does not
//    assemble a bundle: a dropped folder is refused as an unsupported file,
//    and scripts a SKILL.md references are not read. On a multi-file bundle the
//    browser's findings are a subset of the CLI's.
// 2. The browser has no coverage pass (runtime-coverage, policy profiles). The
//    score, grade and findings still match, but the CLI can raise the
//    recommendation (a pipe-to-shell, an eval on unresolved input, a missing
//    referenced file). The browser never reports a stricter recommendation
//    than the CLI, and with no coverage gap the two are equal.
const ROOT = join(__dirname, "..", "..", "..");
const RANK = { approve: 0, warn: 1, block: 2 } as const;
const id = (f: Finding) => `${f.analysisPass}|${f.category}|${f.severity}|${f.title}|${f.lineNumber ?? ""}`;
const ids = (fs: Finding[]) => fs.map(id).sort();

const decoded = mkdtempSync(join(tmpdir(), "clawvet-parity-"));
afterAll(() => rmSync(decoded, { recursive: true, force: true }));

function fixtures(): string[] {
  const out: string[] = [];
  for (const base of ["benchmarks/benign", "benchmarks/hard-negatives", "benchmarks/malicious", "apps/api/test/fixtures", "packages/cli/test/fixtures"]) {
    for (const name of readdirSync(join(ROOT, base)).sort()) {
      const dir = join(ROOT, base, name);
      if (existsSync(join(dir, "SKILL.md"))) out.push(dir);
      else if (existsSync(join(dir, "SKILL.md.b64"))) {
        // Malicious fixtures are committed base64-encoded; decode to a temp copy.
        const copy = join(decoded, name);
        mkdirSync(copy);
        writeFileSync(join(copy, "SKILL.md"), Buffer.from(readFileSync(join(dir, "SKILL.md.b64"), "utf8"), "base64"));
        out.push(copy);
      }
    }
  }
  return out;
}

async function cliScan(dir: string) {
  let out = "";
  const log = vi.spyOn(console, "log").mockImplementation((s: string) => { out += s; });
  const err = vi.spyOn(console, "error").mockImplementation(() => {});
  try { await scanCommand(dir, { format: "json" }); }
  finally { log.mockRestore(); err.mockRestore(); process.exitCode = undefined; }
  return JSON.parse(out);
}

describe("playground and CLI agree on committed fixtures", { timeout: 120000 }, () => {
  const dirs = fixtures();

  it("covers every fixture family", () => {
    expect(dirs.length).toBeGreaterThanOrEqual(100);
  });

  it("matches score, grade, findings and recommendation, with the documented differences", async () => {
    const report: string[] = [];
    let singleFile = 0, coverageRaised = 0, multiFile = 0;
    for (const dir of dirs) {
      const cli = await cliScan(dir);
      // A dropped SKILL.md is named "SKILL.md", so the browser has no folder name to fall back on.
      const web = await scanPlayground(readFileSync(join(dir, "SKILL.md"), "utf8"), { fileName: "SKILL.md" });
      const name = basename(dir);
      if (cli.coverage.files.length > 1) {
        multiFile++;
        expect(ids(web.findings).filter((k) => !ids(cli.findings).includes(k)), name).toEqual([]);
        expect(RANK[web.recommendation!], name).toBeLessThanOrEqual(RANK[cli.recommendation as keyof typeof RANK]);
        report.push(`${name}: bundle of ${cli.coverage.files.length} files, CLI ${cli.riskScore}/${cli.recommendation}, browser ${web.riskScore}/${web.recommendation}`);
        continue;
      }
      singleFile++;
      expect({ score: web.riskScore, grade: web.riskGrade, findings: ids(web.findings) }, name)
        .toEqual({ score: cli.riskScore, grade: cli.riskGrade, findings: ids(cli.findings) });
      // Without a frontmatter name the CLI falls back to the folder name, which a dropped file does not have.
      if (/^name:/m.test(readFileSync(join(dir, "SKILL.md"), "utf8"))) expect(web.skillName, name).toBe(cli.skillName);
      const gaps = cli.coverage.issues.length + cli.coverage.warnings.length;
      if (gaps === 0) expect(web.recommendation, name).toBe(cli.recommendation);
      else {
        expect(RANK[web.recommendation!], name).toBeLessThanOrEqual(RANK[cli.recommendation as keyof typeof RANK]);
        if (web.recommendation !== cli.recommendation) coverageRaised++;
      }
    }
    // Keep the measured counts visible in the test log.
    console.info(`parity: ${singleFile} single-file fixtures identical in score, grade and findings; ${coverageRaised} where the CLI's coverage pass raised the recommendation; ${multiFile} multi-file bundles. ${report.join("; ")}`);
    expect(multiFile).toBeGreaterThan(0);
  });
});

describe("playground ClawHub names", () => {
  it("maps names and clawhub.ai pages to the catalog API, and leaves URLs to the GitHub path", () => {
    expect(resolveClawHubSkill("clawvet")).toEqual({ apiUrl: "https://clawhub.ai/api/v1/skills/clawvet", skillName: "clawvet" });
    expect(resolveClawHubSkill("@mohibshaikh/clawvet")?.apiUrl).toBe("https://clawhub.ai/api/v1/skills/clawvet?ownerHandle=mohibshaikh");
    expect(resolveClawHubSkill("https://clawhub.ai/mohibshaikh/skills/clawvet")?.apiUrl).toBe("https://clawhub.ai/api/v1/skills/clawvet?ownerHandle=mohibshaikh");
    for (const other of ["github.com/o/r", "https://github.com/o/r", "https://example.com/SKILL.md", "../x", "a/b/c", ""]) {
      expect(resolveClawHubSkill(other), other).toBeUndefined();
    }
  });
});
