// No imports: app.ts loads this in the UI bundle without pulling in the scanner.

/** The fallback name the CLI would take from a folder; the browser only has a file name. */
export function fallbackName(fileName: string): string | undefined {
  const base = fileName.replace(/\.[^.]+$/, "");
  return /^(?:SKILL|AGENTS|CLAUDE|untitled)$/i.test(base) || !base ? undefined : base;
}
