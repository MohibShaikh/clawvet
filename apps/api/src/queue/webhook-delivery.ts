import { assertUrlIsPublic, fetchPublicUrl } from "../services/ssrf-guard.js";

export interface WebhookTarget {
  url: string;
  active: boolean | null;
  events: unknown;
}

export interface WebhookScanSummary {
  skillName: string;
  riskScore: number;
  riskGrade: string;
  findingsCount: { critical: number; high: number; medium: number; low: number };
  recommendation?: string;
}

export interface WebhookDeliveryOutcome {
  url: string;
  status: "delivered" | "blocked" | "failed";
  durationMs: number;
  error?: string;
}

export interface WebhookDeliveryDeps {
  assertUrlIsPublic?: typeof assertUrlIsPublic;
  fetchPublicUrl?: typeof fetchPublicUrl;
  now?: () => number;
  logError?: (message: string, err: unknown) => void;
  timeoutMs?: number;
  concurrency?: number;
}

const DEFAULT_WEBHOOK_CONCURRENCY = 8;

/** Queue wait time in ms from BullMQ `job.timestamp` to worker start, clamped at 0. */
export function computeQueueWaitMs(enqueuedAt?: number, startedAt: number = Date.now()): number | undefined {
  if (typeof enqueuedAt !== "number" || !Number.isFinite(enqueuedAt)) return undefined;
  return Math.max(0, startedAt - enqueuedAt);
}

/**
 * Delivers matching active webhooks with bounded concurrency so one slow or
 * unreachable endpoint does not stall subsequent deliveries, while preventing
 * unbounded outbound socket fan-out.
 */
export async function deliverWebhooks(
  hooks: readonly WebhookTarget[],
  scanId: string,
  result: WebhookScanSummary,
  deps: WebhookDeliveryDeps = {}
): Promise<{ outcomes: WebhookDeliveryOutcome[]; totalMs: number }> {
  const now = deps.now ?? (() => performance.now());
  const checkUrl = deps.assertUrlIsPublic ?? assertUrlIsPublic;
  const send = deps.fetchPublicUrl ?? fetchPublicUrl;
  const logError = deps.logError ?? ((msg, err) => console.error(msg, err));
  const timeoutMs = deps.timeoutMs ?? 10000;
  const concurrency = Math.max(1, Math.floor(deps.concurrency ?? DEFAULT_WEBHOOK_CONCURRENCY));

  const eligible = hooks.filter((hook) => {
    if (!hook.active || !Array.isArray(hook.events)) return false;
    return (
      hook.events.includes("scan.complete") ||
      (hook.events.includes("scan.critical") && result.findingsCount.critical > 0)
    );
  });

  if (eligible.length === 0) return { outcomes: [], totalMs: 0 };

  const started = now();
  const body = JSON.stringify({
    event: result.findingsCount.critical > 0 ? "scan.critical" : "scan.complete",
    scanId,
    skillName: result.skillName,
    riskScore: result.riskScore,
    riskGrade: result.riskGrade,
    findingsCount: result.findingsCount,
    recommendation: result.recommendation,
  });

  const deliverOne = async (hook: WebhookTarget): Promise<WebhookDeliveryOutcome> => {
    const hookStart = now();
    // Re-validate at delivery time: a webhook stored before this guard existed
    // (or whose DNS since changed) must not be used to reach internal hosts.
    try {
      await checkUrl(hook.url);
    } catch (err) {
      logError(`Webhook delivery to ${hook.url} blocked (unsafe target):`, err);
      return {
        url: hook.url,
        status: "blocked",
        durationMs: Math.max(0, now() - hookStart),
        error: err instanceof Error ? err.message : String(err),
      };
    }

    try {
      // fetchPublicUrl pins the validated IP at connect time (no DNS-rebinding
      // window) and never follows redirects (no redirect-to-internal SSRF).
      await send(hook.url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        timeoutMs,
      });
      return {
        url: hook.url,
        status: "delivered",
        durationMs: Math.max(0, now() - hookStart),
      };
    } catch (err) {
      logError(`Webhook delivery to ${hook.url} failed:`, err);
      return {
        url: hook.url,
        status: "failed",
        durationMs: Math.max(0, now() - hookStart),
        error: err instanceof Error ? err.message : String(err),
      };
    }
  };

  const outcomes = new Array<WebhookDeliveryOutcome>(eligible.length);
  let nextIndex = 0;
  const workerCount = Math.min(concurrency, eligible.length);
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIndex < eligible.length) {
        const index = nextIndex++;
        outcomes[index] = await deliverOne(eligible[index]);
      }
    })
  );

  return { outcomes, totalMs: Math.max(0, now() - started) };
}
