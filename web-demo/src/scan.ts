// The playground's scan entry point, free of the DOM so the parity test in
// apps/api/test/web-demo-parity.test.ts can run the exact call the browser makes.
import { scanSkill } from "@clawvet/shared";
import type { BundledFile, ScanResult } from "@clawvet/shared";

export const SCRIPT_EXT = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts)$/i;

export interface PlaygroundSource {
  /** Name of the dropped, uploaded or fetched file; "SKILL.md" for pasted text and samples. */
  fileName: string;
  /** Skill name from a fetched URL's folder, when there is one. */
  skillName?: string;
}

function bundledFiles(fileName: string, lineCount: number): BundledFile[] | undefined {
  // A bare script is all code; markdown leaves only fenced blocks as code.
  return SCRIPT_EXT.test(fileName) ? [{ path: fileName, startLine: 1, endLine: lineCount }] : undefined;
}

/** The fallback name the CLI would take from a folder; the browser only has a file name. */
export function fallbackName(fileName: string): string | undefined {
  const base = fileName.replace(/\.[^.]+$/, "");
  return /^(?:SKILL|AGENTS|CLAUDE|untitled)$/i.test(base) || !base ? undefined : base;
}

/** Scan one file's text as the playground does. There is no bundle assembly. */
export function scanPlayground(content: string, source: PlaygroundSource): Promise<ScanResult> {
  return scanSkill(content, {
    skillName: source.skillName ?? fallbackName(source.fileName),
    skipCache: true,
    files: bundledFiles(source.fileName, content.split("\n").length),
  });
}
