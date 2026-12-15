import { Worker } from "bullmq";
import { eq } from "drizzle-orm";
import { scanSkill } from "../services/scanner.js";
import { db, schema } from "../db/index.js";
import { computeQueueWaitMs, deliverWebhooks } from "./webhook-delivery.js";

const redisUrl = new URL(process.env.REDIS_URL || "redis://localhost:6379");

const connection = {
  host: redisUrl.hostname,
  port: Number(redisUrl.port || 6379),
  username: redisUrl.username || undefined,
  password: redisUrl.password || undefined,
  db: redisUrl.pathname ? Number(redisUrl.pathname.replace("/", "") || 0) : 0,
  maxRetriesPerRequest: null,
  ...(redisUrl.protocol === "rediss:" && { tls: {} }),
};

const worker = new Worker(
  "scans",
  async (job) => {
    const { scanId, content, semantic } = job.data;
    const queueWaitMs = computeQueueWaitMs(job.timestamp);
    console.log(
      `Processing scan ${scanId}${queueWaitMs !== undefined ? ` (queueWaitMs=${Math.round(queueWaitMs)})` : ""}`
    );

    // Mark as scanning
    await db
      .update(schema.scans)
      .set({ status: "scanning" })
      .where(eq(schema.scans.id, scanId));

    try {
      const scanStart = performance.now();
      const result = await scanSkill(content, { semantic });
      const scanMs = performance.now() - scanStart;

      // Update scan record
      await db
        .update(schema.scans)
        .set({
          status: "complete",
          riskScore: result.riskScore,
          riskGrade: result.riskGrade,
          findingsCount: result.findingsCount,
          skillName: result.skillName,
          skillVersion: result.skillVersion || null,
          completedAt: new Date(),
        })
        .where(eq(schema.scans.id, scanId));

      // Insert findings
      if (result.findings.length > 0) {
        await db.insert(schema.findings).values(
          result.findings.map((f) => ({
            scanId,
            category: f.category,
            severity: f.severity,
            title: f.title,
            description: f.description,
            evidence: f.evidence || null,
            lineNumber: f.lineNumber ?? null,
            analysisPass: f.analysisPass,
          }))
        );
      }

      // Fire webhooks concurrently for this user's scan
      const scan = await db.query.scans.findFirst({
        where: eq(schema.scans.id, scanId),
      });

      let webhookMs = 0;
      let delivered = 0;
      let blocked = 0;
      let failed = 0;
      if (scan?.userId) {
        const hooks = await db.query.webhooks.findMany({
          where: eq(schema.webhooks.userId, scan.userId),
        });
        const delivery = await deliverWebhooks(hooks, scanId, result);
        webhookMs = delivery.totalMs;
        for (const o of delivery.outcomes) {
          if (o.status === "delivered") delivered++;
          else if (o.status === "blocked") blocked++;
          else failed++;
        }
      }

      const webhookTotal = delivered + blocked + failed;
      console.log(
        `Scan ${scanId} complete: score=${result.riskScore} grade=${result.riskGrade}` +
          `${queueWaitMs !== undefined ? ` queueWaitMs=${Math.round(queueWaitMs)}` : ""}` +
          ` scanMs=${scanMs.toFixed(1)} webhookMs=${webhookMs.toFixed(1)}` +
          ` webhooks=${delivered}/${webhookTotal}` +
          `${blocked > 0 ? ` blocked=${blocked}` : ""}` +
          `${failed > 0 ? ` failed=${failed}` : ""}`
      );
      return result;
    } catch (err) {
      await db
        .update(schema.scans)
        .set({ status: "failed" })
        .where(eq(schema.scans.id, scanId));
      throw err;
    }
  },
  { connection, concurrency: 5 }
);

worker.on("completed", (job) => {
  console.log(`Job ${job.id} completed`);
});

worker.on("failed", (job, err) => {
  console.error(`Job ${job?.id} failed:`, err);
});

export { worker };
