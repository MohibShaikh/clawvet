import { SemanticUnavailableError, type SemanticConfig } from "./config.js";

// A verdict is a few kilobytes. A larger body is an error, never parsed: parsing
// is synchronous and would hold the deadline timer off.
export const RESPONSE_MAX_BYTES = 1024 * 1024;

async function readCapped(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("empty body");
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > RESPONSE_MAX_BYTES) { await reader.cancel().catch(() => {}); throw new Error("response too large"); }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/**
 * Token counts as the provider reported them. A field the reply lacks stays
 * undefined. Anthropic's input_tokens excludes cached tokens; an OpenAI-style
 * prompt_tokens includes its cached_tokens, reported here as cacheReadInputTokens.
 */
export interface SemanticUsage {
  inputTokens?: number;
  outputTokens?: number;
  /** Anthropic prompt caching: tokens written to and read from the cache. */
  cacheCreationInputTokens?: number;
  cacheReadInputTokens?: number;
}

/** One judge request, or one judgment built from several (see combineMetrics). */
export interface SemanticMetrics extends SemanticUsage {
  provider: SemanticConfig["provider"];
  model: string;
  /** Wall clock from sending the request to the parsed reply; 0 for a cache hit. */
  latencyMs: number;
  /** Provider requests made. 0 when every verdict came from the local cache. */
  requests: number;
  cached: boolean;
}

const count = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : undefined;

/** Reads `usage` from an Anthropic Messages or OpenAI-compatible chat completion body. */
export function parseUsage(body: unknown, provider: SemanticConfig["provider"]): SemanticUsage {
  const usage = (body as { usage?: Record<string, unknown> } | null)?.usage;
  if (!usage || typeof usage !== "object") return {};
  const fields: SemanticUsage = provider === "anthropic"
    ? { inputTokens: count(usage.input_tokens), outputTokens: count(usage.output_tokens),
        cacheCreationInputTokens: count(usage.cache_creation_input_tokens), cacheReadInputTokens: count(usage.cache_read_input_tokens) }
    : { inputTokens: count(usage.prompt_tokens), outputTokens: count(usage.completion_tokens),
        cacheReadInputTokens: count((usage.prompt_tokens_details as Record<string, unknown> | undefined)?.cached_tokens) };
  return Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined));
}

/** Metrics for a judgment made of several requests (runs > 1) or served from the cache. */
export function combineMetrics(config: Pick<SemanticConfig, "provider" | "model">, parts: SemanticMetrics[], latencyMs: number): SemanticMetrics {
  if (!parts.length) return { provider: config.provider, model: config.model, latencyMs: 0, requests: 0, cached: true };
  const sum = (key: keyof SemanticUsage) => parts.every((p) => p[key] !== undefined) ? parts.reduce((a, p) => a + p[key]!, 0) : undefined;
  const combined: SemanticMetrics = { provider: config.provider, model: config.model, latencyMs, requests: parts.length, cached: false,
    inputTokens: sum("inputTokens"), outputTokens: sum("outputTokens"),
    cacheCreationInputTokens: sum("cacheCreationInputTokens"), cacheReadInputTokens: sum("cacheReadInputTokens") };
  return Object.fromEntries(Object.entries(combined).filter(([, v]) => v !== undefined)) as unknown as SemanticMetrics;
}

export interface JudgePrompt {
  /** The whole system prompt. */
  system: string;
  user: string;
  /**
   * `system` split into a static part that is the same on every request and
   * the per-request rest, in that order. Anthropic's own API caches the static
   * part; every other endpoint gets `system` as one string.
   */
  systemBlocks?: readonly [cached: string, uncached: string];
  /** Room for the reply; 4096 unless set. */
  maxTokens?: number;
  /** How long the model may think, where that is a setting (takesEffort). */
  effort?: "low";
}

// Models this was measured on. Others reject the field or read it differently.
const takesEffort = (config: SemanticConfig) => config.provider === "anthropic" && config.model.startsWith("claude-haiku-5-5");

// Prompt caching is only requested from Anthropic's own endpoint: a proxy or
// another platform may reject `cache_control` or bill it differently.
function anthropicSystem(config: SemanticConfig, prompt: JudgePrompt): string | object[] {
  if (!prompt.systemBlocks || new URL(config.baseUrl).hostname !== "api.anthropic.com") return prompt.system;
  const [cached, uncached] = prompt.systemBlocks;
  return [{ type: "text", text: cached, cache_control: { type: "ephemeral" } }, { type: "text", text: uncached }];
}

export async function requestVerdictWithMetrics(
  config: SemanticConfig, prompt: JudgePrompt, signal: AbortSignal,
): Promise<{ text: string; metrics: SemanticMetrics }> {
  const started = performance.now();
  const anthropic = config.provider === "anthropic";
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (anthropic) {
    headers["x-api-key"] = config.apiKey!;
    headers["anthropic-version"] = "2023-06-01";
  } else if (config.apiKey) headers.authorization = `Bearer ${config.apiKey}`;
  let response: Response;
  try {
    response = await fetch(`${config.baseUrl.replace(/\/$/, "")}/${anthropic ? "messages" : "chat/completions"}`, {
      method: "POST", headers, signal, redirect: "error",
      body: JSON.stringify({
        model: config.model, max_tokens: prompt.maxTokens ?? 4096,
        ...(anthropic ? { system: anthropicSystem(config, prompt) } : {}),
        ...(prompt.effort && takesEffort(config) ? { output_config: { effort: prompt.effort } } : {}),
        messages: [...(anthropic ? [] : [{ role: "system", content: prompt.system }]), { role: "user", content: prompt.user }],
      }),
    });
  } catch {
    throw new SemanticUnavailableError(signal.aborted ? "timeout" : "network");
  }
  if (!response.ok) throw new SemanticUnavailableError("http", response.status);
  try {
    const body = JSON.parse(await readCapped(response)) as { content?: { type: string; text: string }[]; choices?: { message?: { content?: string } }[]; usage?: unknown };
    const text = anthropic
      ? (Array.isArray(body.content) ? body.content.filter((block: { type: string }) => block.type === "text").map((block: { text: string }) => block.text).join("") : undefined)
      : body.choices?.[0]?.message?.content;
    if (typeof text !== "string" || !text) throw new Error();
    const usage = parseUsage(body, config.provider);
    return { text, metrics: { provider: config.provider, model: config.model, latencyMs: performance.now() - started, requests: 1, cached: false, ...usage } };
  } catch {
    throw new SemanticUnavailableError(signal.aborted ? "timeout" : "invalid_response");
  }
}
