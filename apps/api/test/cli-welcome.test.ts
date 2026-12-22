import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import chalk from "chalk";
import { afterEach, describe, expect, it } from "vitest";
import { playWelcome, welcome } from "../../../packages/cli/src/owl.js";

const level = chalk.level;
afterEach(() => { chalk.level = level; });

describe("start screen", () => {
  it("draws the owl beside the name when there is colour and room", () => {
    chalk.level = 3;
    const out = welcome("1.2.3", { starters: true, columns: 80 });
    expect(out).toContain("▀");
    const plain = out.replace(/\x1b\[[0-9;]*m/g, "");
    expect(plain).toContain("ClawVet v1.2.3");
    expect(plain).toContain("clawvet scan <skill>");
    for (const line of plain.split("\n")) expect(line.length).toBeLessThanOrEqual(64);
  });

  it.each([["no colour", 0, 80], ["a narrow terminal", 3, 50]] as const)("prints only the text with %s", (_, chalkLevel, columns) => {
    chalk.level = chalkLevel;
    const out = welcome("1.2.3", { columns });
    expect(out).not.toMatch(/[▀▄]/);
    expect(out).toContain("Checks AI agent skills");
  });

  it("jumps up once and ends on the still screen", async () => {
    chalk.level = 3;
    const ci = process.env.CI;
    delete process.env.CI;
    const writes: string[] = [];
    try {
      await playWelcome("1.2.3", {}, { columns: 80, write: (s: string) => writes.push(s) } as unknown as NodeJS.WriteStream);
    } finally {
      if (ci !== undefined) process.env.CI = ci;
    }
    // Every frame is as tall as the cursor then moves back up, so nothing is left behind.
    for (let i = 0; i < writes.length - 1; i += 2) expect(writes[i + 1]).toBe(`\x1b[${writes[i].split("\n").length - 1}A`);
    expect(writes.length).toBeGreaterThan(3);
    expect(writes.at(-1)).toBe(`${welcome("1.2.3")}\n`);
  });

  it("leaves piped output as it was: usage on stderr, exit 1", () => {
    const cli = fileURLToPath(new URL("../../../packages/cli/src/index.ts", import.meta.url));
    const run = spawnSync(process.execPath, ["--import", "tsx", cli], { encoding: "utf8", env: { ...process.env, FORCE_COLOR: "3" } });
    expect(run.status).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("Usage: clawvet");
    expect(run.stderr).not.toContain("▀");
  }, 60_000);
});
