import { expect } from "vitest";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

// Shared by the tests that pin gate decisions in a committed JSON file.
//
// Each entry has a label (malicious or not) and one decision per profile.
// Either direction fails. A worse decision is a regression. A better one is a
// closed gap: regenerate the file with the env var so the gain is held.
// Regenerating refuses while any decision is worse than its pin.

export type Decision = "allow" | "warn" | "block";
export type Decisions = Record<string, Record<string, Decision>>;

const RANK: Record<Decision, number> = { allow: 0, warn: 1, block: 2 };

export function checkRatchet(file: string, env: string, labels: Record<string, boolean>, current: Decisions): void {
  const pinned: Decisions = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {};
  const worse: string[] = [];
  const better: string[] = [];
  const unpinned: string[] = [];
  for (const [id, byProfile] of Object.entries(current)) {
    for (const [profile, now] of Object.entries(byProfile)) {
      const was = pinned[id]?.[profile];
      if (!was) { unpinned.push(`${id} (${profile}): ${now}`); continue; }
      const moved = labels[id] ? RANK[now] - RANK[was] : RANK[was] - RANK[now];
      if (moved < 0) worse.push(`${id} (${profile}): ${was} -> ${now}`);
      if (moved > 0) better.push(`${id} (${profile}): ${was} -> ${now}`);
    }
  }
  const removed = Object.keys(pinned).filter((id) => !current[id]);
  if (process.env[env]) {
    expect(worse, "refusing to pin regressions").toEqual([]);
    // One entry per line, so a diff shows exactly which decision moved.
    const lines = Object.entries(current).map(([id, d]) => `  ${JSON.stringify(id)}: ${JSON.stringify(d)}`);
    writeFileSync(file, `{\n${lines.join(",\n")}\n}\n`);
    return;
  }
  expect(worse, "decisions got worse than the pinned ones").toEqual([]);
  expect(better, `gaps closed: regenerate benchmarks/${basename(file)} with ${env}=1`).toEqual([]);
  expect(unpinned, "entries with no pinned decision").toEqual([]);
  expect(removed, "pinned entries no longer generated").toEqual([]);
}

/** Entries that miss their target: a malicious one allowed, a safe one stopped. */
export function gaps(labels: Record<string, boolean>, current: Decisions, profile = "default"): string[] {
  return Object.entries(current)
    .filter(([id, d]) => (labels[id] ? d[profile] === "allow" : d[profile] !== "allow"))
    .map(([id, d]) => `${id}: ${d[profile]}`);
}
