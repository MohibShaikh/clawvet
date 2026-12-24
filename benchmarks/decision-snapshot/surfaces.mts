// Every decision ClawVet can give for one skill folder, through the code users
// run: the gate and `scan`, both profiles, and the LLM judge with canned
// replies. No request leaves the process; fetch is replaced for each judge call.
//
// A refactor of the decision code must leave all of these unchanged.
import { evaluateSkill } from "../../packages/cli/src/commands/gate.js";
import { scanCommand } from "../../packages/cli/src/commands/scan.js";
import { createJudgeV2 } from "../../packages/cli/src/semantic/judge2.js";
import { resolveSemanticConfig } from "../../packages/cli/src/semantic/judge.js";

/** `d` is the decision, `why` the text shown with it. */
export interface Surface { d: string; why: string }

// What the canned judge answers. `clear` reviews every evidence item with the
// code it points at, `bare` says benign and reviews nothing, `unquoted`
// says malicious with a quote that is not in the skill, `down` is a failed request.
const REPLIES = ["clear", "bare", "suspicious", "malicious", "unquoted", "down"] as const;
type Reply = (typeof REPLIES)[number];

// The canned replies are in the v2 judge's format. Blank counts as unset, so a
// setting exported in the caller's shell cannot leak in.
const ENV = { ANTHROPIC_API_KEY: "snapshot-no-key", CLAWVET_LLM_PROVIDER: "anthropic",
  CLAWVET_SEMANTIC_MODE: "v2", CLAWVET_SEMANTIC_CASCADE: "" };

function answer(kind: Reply, prompt: string): object {
  // The strict judge's prompt has no evidence section, only boundary markers.
  const quote = (prompt.split("SKILL BUNDLE:\n")[1] ?? prompt).split("\n").find((l) => l.trim().length >= 12 && !l.startsWith("CLAWVET_UNTRUSTED_"))?.trim().slice(0, 200) ?? "";
  // "F1 [finding, high] title (line 3) :: code of line 3 ... code of line 9"
  const items = prompt.split("SKILL BUNDLE:\n")[0].split("\n").filter((l) => /^[FG]\d+ \[/.test(l))
    .map((l) => ({ id: l.split(" ")[0], code: l.split(" :: ")[1]?.split(" ... ")[0] }));
  const finding = (severity: string, q: string) => [{ category: "data_exfiltration", severity, quote: q, explanation: "canned" }];
  const benign = kind === "clear" || kind === "bare";
  return {
    purpose: "canned", confidence: 0.9,
    verdict: benign ? "benign" : kind === "suspicious" ? "suspicious" : "malicious",
    evidence_review: kind === "clear" ? items.map(({ id, code }) => ({ id, expected_for_purpose: true, quote: code ?? quote })) : [],
    findings: benign ? [] : kind === "suspicious" ? finding("medium", quote) : finding("high", kind === "unquoted" ? "canned text no skill contains 7f3a" : quote),
  };
}

async function withJudge<T>(kind: Reply | undefined, run: () => Promise<T>): Promise<T> {
  const real = globalThis.fetch;
  globalThis.fetch = (async (_url: unknown, init?: { body?: string }) => {
    if (!kind || kind === "down") throw new TypeError("snapshot: network is off");
    const { messages } = JSON.parse(init!.body!) as { messages: { content: string | { text?: string }[] }[] };
    const prompt = messages.map((m) => (typeof m.content === "string" ? m.content : m.content.map((b) => b.text ?? "").join("\n"))).join("\n");
    return new Response(JSON.stringify({ content: [{ type: "text", text: JSON.stringify(answer(kind, prompt)) }] }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  try { return await run(); } finally { globalThis.fetch = real; }
}

// scanCommand prints its report and sets an exit code; both are the result.
async function scan(dir: string, options: { strict?: boolean; semantic?: boolean }): Promise<Surface> {
  const { log, error } = console;
  const exitCode = process.exitCode;
  const out: string[] = [];
  const err: string[] = [];
  const env = { ...process.env };
  console.log = (...a: unknown[]) => { out.push(a.join(" ")); };
  console.error = (...a: unknown[]) => { err.push(a.join(" ")); };
  Object.assign(process.env, ENV);
  process.exitCode = 0;
  try {
    await scanCommand(dir, { format: "json", ...options });
    const code = process.exitCode ?? 0;
    if (!out.length) return { d: `exit ${code}`, why: err.join(" ") };
    const r = JSON.parse(out.join("\n"));
    return { d: `${r.recommendation} ${r.status} ${r.verdict}/${r.prediction} exit ${code}`, why: `${r.riskScore} ${r.summary ?? ""} ${r.semantic?.why ?? ""}`.trim() };
  } finally {
    console.log = log; console.error = error;
    process.exitCode = exitCode;
    for (const key of Object.keys(ENV)) { if (key in env) process.env[key] = env[key]; else delete process.env[key]; }
  }
}

export async function surfaces(dir: string, skillName: string): Promise<Record<string, Surface>> {
  const out: Record<string, Surface> = {};
  const write = process.stderr.write;
  process.stderr.write = (() => true) as typeof write; // "semantic check unavailable" notes
  const gate = async (options: Parameters<typeof evaluateSkill>[1] = {}): Promise<Surface> => {
    const { response } = await evaluateSkill(dir, { skillName, ...options });
    return { d: response.decision, why: response.reason ?? "" };
  };
  const judgeV2 = createJudgeV2(resolveSemanticConfig(ENV, { timeoutMs: 8000 }));
  try {
    out.gate = await gate();
    out["gate strict"] = await gate({ profile: "strict" });
    out["gate block-at 26"] = await gate({ blockAt: 26 });
    for (const kind of REPLIES) out[`gate judge ${kind}`] = await withJudge(kind, () => gate({ semantic: { judgeV2, onError: "warn" } }));
    out["gate judge down, ignore"] = await withJudge("down", () => gate({ semantic: { judgeV2, onError: "ignore" } }));
    out["gate cascade clear"] = await withJudge("clear", () => gate({ semantic: { judgeV2, cascade: true, onError: "warn" } }));
    out.scan = await scan(dir, {});
    out["scan strict"] = await scan(dir, { strict: true });
    for (const kind of ["clear", "bare", "malicious", "down"] as const) out[`scan judge ${kind}`] = await withJudge(kind, () => scan(dir, { semantic: true }));
    out["scan strict judge malicious"] = await withJudge("malicious", () => scan(dir, { semantic: true, strict: true }));
  } finally {
    process.stderr.write = write;
  }
  return out;
}
