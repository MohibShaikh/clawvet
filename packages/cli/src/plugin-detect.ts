import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";

// Which plugin format a folder is; see plugin.ts for where each one comes from.
// Apart from plugin.ts because bare-target.ts runs before every command.

export type PluginFormat = "native" | "hook-pack" | "codex" | "cursor" | "claude" | "agent";

export interface PluginInfo {
  format: PluginFormat;
  /** The manifest read first: package.json, openclaw.plugin.json, or a bundle's plugin.json. */
  manifest?: string;
  /** Plugin id from openclaw.plugin.json or the bundle manifest, else the npm name. */
  id?: string;
  version?: string;
}

export const BUNDLE_MANIFESTS: Array<[PluginFormat, string]> = [
  ["codex", ".codex-plugin/plugin.json"],
  ["cursor", ".cursor-plugin/plugin.json"],
  ["claude", ".claude-plugin/plugin.json"],
];
const MANIFESTLESS_CLAUDE = ["skills", "commands", "agents", "hooks/hooks.json", ".mcp.json", ".lsp.json", "settings.json"];

// A manifest is small JSON. Read it bounded, without following a link, and
// treat anything unreadable as absent: the assembly reports it.
export function readJson(root: string, path: string): Record<string, unknown> | undefined {
  let fd: number | undefined;
  try {
    fd = openSync(join(root, path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 256 * 1024) return undefined;
    const buffer = Buffer.alloc(stat.size);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (!count) break;
      length += count;
    }
    const value = JSON.parse(buffer.subarray(0, length).toString("utf8")) as unknown;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  } catch { return undefined; }
  finally { if (fd !== undefined) closeSync(fd); }
}

export function exists(root: string, path: string): boolean {
  let fd: number | undefined;
  try { fd = openSync(join(root, path), constants.O_RDONLY | constants.O_NONBLOCK); return true; }
  catch { return false; }
  finally { if (fd !== undefined) closeSync(fd); }
}

const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);
export const list = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string" && x.length > 0);

/** Which plugin format a directory is, or undefined when it is not a plugin OpenClaw would install. */
export function detectPlugin(root: string): PluginInfo | undefined {
  const pkg = readJson(root, "package.json");
  const oc = pkg?.openclaw && typeof pkg.openclaw === "object" ? pkg.openclaw as Record<string, unknown> : undefined;
  const native = readJson(root, "openclaw.plugin.json");
  const version = str(pkg?.version);
  if (list(oc?.extensions).length) return { format: "native", manifest: "package.json", id: str(native?.id) ?? str(pkg?.name), version };
  if (list(oc?.hooks).length) return { format: "hook-pack", manifest: "package.json", id: str(pkg?.name), version };
  for (const [format, path] of BUNDLE_MANIFESTS) {
    if (exists(root, path)) {
      const m = readJson(root, path);
      return { format, manifest: path, id: str(m?.id) ?? str(m?.name), version: str(m?.version) };
    }
  }
  if (native) return { format: "native", manifest: "openclaw.plugin.json", id: str(native.id), version: str(native.version) ?? version };
  const agent = readJson(root, "plugin.json");
  if (agent && str(agent.$schema)?.startsWith("https://agent-plugins.org/")) {
    return { format: "agent", manifest: "plugin.json", id: str(agent.id) ?? str(agent.name), version: str(agent.version) };
  }
  if (MANIFESTLESS_CLAUDE.some((path) => exists(root, path))) return { format: "claude" };
  return undefined;
}
