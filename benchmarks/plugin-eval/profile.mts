#!/usr/bin/env -S npx tsx
// Times the gate's two steps on one plugin, assembly and the static scan, at
// several total-size limits, to choose PLUGIN_LIMITS. Sandbox only, like
// evaluate.mts. Each size runs in a fresh scanner state except module load.
//
// Usage: npx tsx profile.mts <plugin dir> [total MiB,MiB,...] [file MiB]
import { scanSkill } from "@clawvet/shared";
import { assemblePlugin, detectPlugin, PLUGIN_LIMITS } from "../../packages/cli/src/plugin.js";

const [dir, sizes = "8", fileMiB = "1"] = process.argv.slice(2);
for (const mib of sizes.split(",").map(Number)) {
  const limits = { ...PLUGIN_LIMITS, fileBytes: Number(fileMiB) * 1024 * 1024, totalBytes: mib * 1024 * 1024, entries: 100_000 };
  let t = performance.now();
  const assembly = assemblePlugin(dir, detectPlugin(dir), limits);
  const assembleMs = performance.now() - t;
  t = performance.now();
  await scanSkill(assembly.content, { skillName: "x", files: assembly.coverage.files, skipCache: true });
  const scanMs = performance.now() - t;
  console.log(JSON.stringify({ limitMiB: mib, chars: assembly.content.length, files: assembly.coverage.files.length, assembleMs: Math.round(assembleMs), scanMs: Math.round(scanMs), totalMs: Math.round(assembleMs + scanMs) }));
}
