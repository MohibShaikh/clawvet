import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

// `clawvet ./my-skill` is what people type first. It means `scan` for a skill,
// and `audit` for a folder of them. A command's name always wins over a folder
// with the same name, and nothing is downloaded unless a web address or
// --remote says so.

const isFolder = (path: string) => { try { return statSync(path).isDirectory(); } catch { return false; } };
// Only a package.json that gives OpenClaw extensions or hooks makes a plugin, as in detectPlugin. This runs
// before every command, so it reads the file instead of loading plugin.ts.
const isPlugin = (dir: string) => {
  if (existsSync(join(dir, "openclaw.plugin.json"))) return true;
  try { const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")); return [pkg?.openclaw?.extensions, pkg?.openclaw?.hooks].flat().some((x) => typeof x === "string" && x); } catch { return false; }
};

function holdsSkills(dir: string): boolean {
  if (existsSync(join(dir, "SKILL.md")) || isPlugin(dir)) return false;
  try { return readdirSync(dir).some((name) => existsSync(join(dir, name, "SKILL.md"))); } catch { return false; }
}

/** The arguments with the command put in, when the first one is something to check. */
export function withCommand(args: string[], commands: ReadonlySet<string>): string[] {
  const [target] = args;
  if (!target || target.startsWith("-") || commands.has(target)) return args;
  if (target.startsWith("https://")) return ["scan", ...args, ...(args.includes("--remote") ? [] : ["--remote"])];
  if (args.includes("--remote")) return ["scan", ...args];
  // Written as a path, so say that nothing is there instead of "unknown command".
  if (!existsSync(target)) return target.includes("/") || target.includes("\\") || target.startsWith(".") ? ["scan", ...args] : args;
  return isFolder(target) && holdsSkills(target) ? ["audit", "--dir", ...args] : ["scan", ...args];
}
