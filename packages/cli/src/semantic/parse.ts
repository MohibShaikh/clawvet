import { SemanticUnavailableError } from "./config.js";

export const normalizeWhitespace = (text: string): string => text.replace(/\s+/g, " ").trim();

export const MIN_QUOTE_CHARS = 6;
export const MIN_QUOTE_ALNUM = 3;

/**
 * Extract the outermost JSON object from a model reply, tolerating prose
 * wrappers or fenced code blocks without backtracking regexes.
 */
export function extractJson(text: string): unknown {
  const first = text.indexOf("{");
  const last = text.lastIndexOf("}");
  if (first >= 0 && last > first) {
    try { return JSON.parse(text.slice(first, last + 1)); } catch { /* fall through to fence handling */ }
  }
  let body = text;
  const fence = text.indexOf("```");
  if (fence >= 0) {
    const close = text.indexOf("```", fence + 3);
    if (close > fence) body = text.slice(text.indexOf("\n", fence) + 1 || fence + 3, close);
  }
  const start = body.indexOf("{");
  const end = body.lastIndexOf("}");
  if (start < 0 || end <= start) throw new SemanticUnavailableError("invalid_response");
  try { return JSON.parse(body.slice(start, end + 1)); }
  catch { throw new SemanticUnavailableError("invalid_response"); }
}

/**
 * True when `quote` is a real, non-trivial excerpt present in `normalizedContent`
 * (and does not echo `apiKey`). Allows an exact match against a short evidence
 * excerpt; otherwise requires >= MIN_QUOTE_CHARS and >= MIN_QUOTE_ALNUM so
 * trivial substrings like "." or "a" cannot clear gaps or ground findings.
 */
export function isGroundedQuote(
  quote: unknown,
  normalizedContent: string | (() => string),
  options: { apiKey?: string; exactAllowed?: string; maxLength?: number; rawContent?: string } = {},
): boolean {
  const maxLength = options.maxLength ?? 1200;
  if (typeof quote !== "string" || quote.length > maxLength) return false;
  if (options.apiKey && quote.includes(options.apiKey)) return false;
  const q = normalizeWhitespace(quote);
  if (!q) return false;
  const matched =
    (options.rawContent !== undefined && options.rawContent.includes(quote)) ||
    (typeof normalizedContent === "function" ? normalizedContent() : normalizedContent).includes(q);
  if (!matched) return false;
  if (options.exactAllowed && q === normalizeWhitespace(options.exactAllowed)) return true;
  return q.length >= MIN_QUOTE_CHARS && (q.match(/[A-Za-z0-9]/g)?.length ?? 0) >= MIN_QUOTE_ALNUM;
}
