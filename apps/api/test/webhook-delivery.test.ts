import { describe, expect, it, vi } from "vitest";
import {
  computeQueueWaitMs,
  deliverWebhooks,
  type WebhookScanSummary,
} from "../src/queue/webhook-delivery.js";

const cleanScan: WebhookScanSummary = {
  skillName: "demo",
  riskScore: 0,
  riskGrade: "A",
  findingsCount: { critical: 0, high: 0, medium: 0, low: 0 },
  recommendation: "approve",
};

const criticalScan: WebhookScanSummary = {
  skillName: "bad",
  riskScore: 95,
  riskGrade: "F",
  findingsCount: { critical: 1, high: 0, medium: 0, low: 0 },
  recommendation: "block",
};

describe("computeQueueWaitMs", () => {
  it("computes elapsed wait time and clamps clock skew to zero", () => {
    expect(computeQueueWaitMs(1000, 1250)).toBe(250);
    expect(computeQueueWaitMs(2000, 1500)).toBe(0);
    expect(computeQueueWaitMs(undefined, 1500)).toBeUndefined();
    expect(computeQueueWaitMs(Number.NaN, 1500)).toBeUndefined();
  });
});

describe("deliverWebhooks", () => {
  it("delivers eligible webhooks concurrently and records per-hook duration", async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const sent: Array<{ url: string; body: string }> = [];

    const hooks = [
      { url: "https://a.example.invalid/hook", active: true, events: ["scan.complete"] },
      { url: "https://b.example.invalid/hook", active: true, events: ["scan.complete"] },
      { url: "https://c.example.invalid/hook", active: true, events: ["scan.complete"] },
    ];

    const { outcomes, totalMs } = await deliverWebhooks(hooks, "scan-1", cleanScan, {
      assertUrlIsPublic: vi.fn(async () => {}) as never,
      fetchPublicUrl: (async (url: string, opts: { body?: string }) => {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        sent.push({ url, body: opts.body ?? "" });
        await new Promise((r) => setTimeout(r, 60));
        inFlight--;
        return { status: 200, headers: {}, body: "" };
      }) as never,
      logError: vi.fn(),
    });

    expect(maxInFlight).toBe(3);
    expect(totalMs).toBeLessThan(150);
    expect(outcomes).toHaveLength(3);
    expect(outcomes.every((o) => o.status === "delivered" && o.durationMs >= 50)).toBe(true);
    expect(sent.map((s) => s.url)).toEqual(hooks.map((h) => h.url));
    expect(JSON.parse(sent[0].body)).toMatchObject({ event: "scan.complete", scanId: "scan-1", skillName: "demo" });
  });

  it("filters inactive hooks and non-matching event subscriptions", async () => {
    const send = vi.fn(async () => ({ status: 200, headers: {}, body: "" }));
    const hooks = [
      { url: "https://inactive.example.invalid/hook", active: false, events: ["scan.complete"] },
      { url: "https://crit-only.example.invalid/hook", active: true, events: ["scan.critical"] },
      { url: "https://malformed.example.invalid/hook", active: true, events: null },
    ];

    const clean = await deliverWebhooks(hooks, "scan-2", cleanScan, {
      assertUrlIsPublic: vi.fn(async () => {}) as never,
      fetchPublicUrl: send as never,
    });
    expect(clean.outcomes).toEqual([]);
    expect(send).not.toHaveBeenCalled();

    const crit = await deliverWebhooks(hooks, "scan-3", criticalScan, {
      assertUrlIsPublic: vi.fn(async () => {}) as never,
      fetchPublicUrl: send as never,
    });
    expect(crit.outcomes).toHaveLength(1);
    expect(crit.outcomes[0]).toMatchObject({ url: "https://crit-only.example.invalid/hook", status: "delivered" });
    expect(JSON.parse((send.mock.calls[0] as unknown as [string, { body: string }])[1].body)).toMatchObject({
      event: "scan.critical",
      scanId: "scan-3",
    });
  });

  it("isolates SSRF blocks and delivery failures so healthy webhooks still succeed", async () => {
    const logError = vi.fn();
    const hooks = [
      { url: "http://127.0.0.1/internal", active: true, events: ["scan.complete"] },
      { url: "https://down.example.invalid/hook", active: true, events: ["scan.complete"] },
      { url: "https://ok.example.invalid/hook", active: true, events: ["scan.complete"] },
    ];

    const { outcomes } = await deliverWebhooks(hooks, "scan-4", cleanScan, {
      assertUrlIsPublic: (async (url: string) => {
        if (url.includes("127.0.0.1")) throw new Error("private IP blocked");
      }) as never,
      fetchPublicUrl: (async (url: string) => {
        if (url.includes("down.")) throw new Error("connection timed out");
        return { status: 200, headers: {}, body: "" };
      }) as never,
      logError,
    });

    expect(outcomes.map((o) => [o.url, o.status])).toEqual([
      ["http://127.0.0.1/internal", "blocked"],
      ["https://down.example.invalid/hook", "failed"],
      ["https://ok.example.invalid/hook", "delivered"],
    ]);
    expect(logError).toHaveBeenCalledTimes(2);
  });

  it("caps parallel webhook deliveries to the configured concurrency limit", async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const hooks = Array.from({ length: 6 }, (_, i) => ({
      url: `https://h${i}.example.invalid/hook`,
      active: true,
      events: ["scan.complete"],
    }));

    const { outcomes } = await deliverWebhooks(hooks, "scan-5", cleanScan, {
      concurrency: 2,
      assertUrlIsPublic: vi.fn(async () => {}) as never,
      fetchPublicUrl: (async () => {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((r) => setTimeout(r, 20));
        inFlight--;
        return { status: 200, headers: {}, body: "" };
      }) as never,
    });

    expect(maxInFlight).toBe(2);
    expect(outcomes.map((o) => o.url)).toEqual(hooks.map((h) => h.url));
    expect(outcomes.every((o) => o.status === "delivered")).toBe(true);
  });
});
