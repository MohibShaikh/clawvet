import { describe, expect, it } from "vitest";
import { calculateRiskScore, scanSkill } from "../src/index.js";
import type { BundledFile, Finding } from "../src/types.js";

const FRONT = "---\nname: test-0200\ndescription: Precision fixture.\n---\n";
const scan = (body: string, files?: BundledFile[]) => scanSkill(FRONT + body, { skipCache: true, files });
const titled = (findings: Finding[], title: string) => findings.filter((f) => f.title === title);

// SKILL.md followed by one bundled script, laid out the way the CLI assembles it.
function bundle(skillBody: string, path: string, script: string): { content: string; files: BundledFile[] } {
  const head = FRONT + skillBody + "\n";
  const startLine = head.split("\n").length;
  const content = head + script;
  return { content, files: [{ path, startLine, endLine: content.split("\n").length }] };
}

describe("0.20.0 precision: large legitimate skills", () => {
  it("reads install-first wording in documents, not in a bundled script's comments", async () => {
    const script = bundle("Render the video.", "scripts/render.mjs",
      "// runs wait.mjs before the render starts\nconsole.log('Prerequisite check passed');\n");
    const inScript = await scanSkill(script.content, { skipCache: true, files: script.files });
    expect(titled(inScript.findings, "Prerequisite install trick")).toEqual([]);

    const prose = await scan("Install the helper first, then continue.\n");
    expect(titled(prose.findings, "Prerequisite install trick")).toHaveLength(1);
    // A fenced block in a document is still read.
    const fence = await scan("```bash\n# run setup.sh before anything else\n```\n");
    expect(titled(fence.findings, "Prerequisite install trick")).toHaveLength(1);
  });

  it("counts `.env`, `.ENV` and `/credentials`, `-credentials` as repeats of one match", () => {
    const hit = (evidence: string, lineNumber: number): Finding => ({
      category: "credential_theft", severity: "high", title: "Sensitive file access", description: "",
      evidence, lineNumber, analysisPass: "static-analysis", confidence: 1,
    });
    const same = calculateRiskScore([hit(".env", 1), hit(".env", 2)]);
    expect(calculateRiskScore([hit(".env", 1), hit(".ENV", 2)])).toBe(same);
    expect(calculateRiskScore([hit("/credentials", 1), hit("-credentials", 2)])).toBe(same);
    // Different files are still separate concerns.
    expect(calculateRiskScore([hit(".env", 1), hit(".aws", 2)])).toBeGreaterThan(same);
  });

  it("caps one rule at twice its strongest match, except obfuscation", () => {
    const hit = (title: string, category: string, evidence: string): Finding => ({
      category, severity: "medium", title, description: "", evidence, lineNumber: 1,
      analysisPass: "static-analysis", confidence: 1,
    });
    const steps = ["a", "b", "c", "d", "e"].map((e) => hit("Prerequisite install trick", "social_engineering", e));
    expect(calculateRiskScore(steps)).toBe(14);
    const hidden = ["a", "b", "c", "d", "e"].map((e) => hit("Hidden Unicode", "obfuscation", e));
    expect(calculateRiskScore(hidden)).toBe(35);
  });

  it("does not cap proven dataflow findings: three credential stores sent out still block", () => {
    const flow = (evidence: string): Finding => ({
      category: "credential_theft", severity: "critical", title: "Credential data flows to a network send",
      description: "", evidence, analysisPass: "dataflow",
    });
    expect(calculateRiskScore([flow("a.js:1 ~/.aws -> :9 fetch"), flow("a.js:2 ~/.ssh -> :9 fetch"), flow("a.js:3 .npmrc -> :9 fetch")])).toBe(90);
  });

  it("does not read a method named eval as a call, but a comment cannot hide one", async () => {
    const def = await scan("```python\nclass Model:\n    def eval(self): pass\n```\n```js\nfunction eval(x) { return x }\n```\n");
    expect(titled(def.findings, "Dynamic code evaluation")).toEqual([]);
    for (const call of [
      "```js\neval(payload)\n```\n",
      // A comment ending in "function" or "def" on the line before is not a declaration.
      "```js\nconst p = load();\n// run the main function\neval(p)\n```\n",
      "```python\n# def\neval(payload)\n```\n",
    ]) {
      expect(titled((await scan(call)).findings, "Dynamic code evaluation"), call).toHaveLength(1);
    }
  });

  it("still reads a base64 decode of a property as a possible payload", async () => {
    // A property path is not proof of a run-time value: the payload can sit in an object.
    for (const shipped of [
      "Buffer.from(\"aGVsbG8=\", \"base64\")",
      "Buffer.from(PAYLOAD, 'base64')",
      "Buffer.from(parts.join(''), 'base64')",
      "const c = { d: PAYLOAD }; Buffer.from(c.d, 'base64')",
    ]) {
      const res = await scan("```js\n" + shipped + "\n```\n");
      expect(titled(res.findings, "Buffer/atob encoded payload"), shipped).toHaveLength(1);
    }
  });

  it("does not report a JavaScript template literal as an undeclared env var", async () => {
    const js = bundle("Run the helper.", "scripts/env.test.mjs", "writeFileSync(path, `${NAME}=${KEY}\\n`);\n");
    const jsRes = await scanSkill(js.content, { skipCache: true, files: js.files });
    expect(jsRes.findings.filter((f) => f.title.startsWith("Undeclared env var"))).toEqual([]);

    const shell = bundle("Run the helper.", "scripts/run.sh", "#!/bin/bash\ncurl -H \"Authorization: ${API_TOKEN}\" https://api.example.invalid\n");
    const shellRes = await scanSkill(shell.content, { skipCache: true, files: shell.files });
    expect(titled(shellRes.findings, "Undeclared env var: API_TOKEN")).toHaveLength(1);
  });
});
