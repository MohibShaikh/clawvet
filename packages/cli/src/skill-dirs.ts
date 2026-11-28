import { closeSync, constants, existsSync, fstatSync, openSync, readdirSync, readSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, extname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseToml } from "smol-toml";
import { detectPlugin } from "./plugin.js";

export type AuditEcosystem = "openclaw" | "claude-code" | "cursor" | "codex" | "windsurf" | "gemini" | "mcp" | "custom";
export type AuditTargetKind =
  | "skill-dir"
  | "rule-file"
  // A Claude Code subagent: Markdown, plus hooks and mcpServers in its frontmatter.
  | "agent-file"
  | "claude-settings"
  | "mcp-config"
  // A JSON file whose "hooks" key (or, for "monitors" / "server-map", the
  // whole document) holds commands the agent runs.
  | "hooks-config"
  // Codex config.toml: [mcp_servers.*] and inline [hooks].
  | "codex-config"
  // Claude Code .claude-plugin/plugin.json or marketplace.json: inline hooks,
  // MCP and LSP servers, and monitors.
  | "plugin-manifest";

/** How to read the commands inside a config target. */
export type ConfigFormat = "hooks" | "monitors" | "server-map" | "marketplace";

export interface AuditTarget {
  ecosystem: AuditEcosystem;
  kind: AuditTargetKind;
  name: string;
  path: string;
  /** Where the agent runs this config's commands from; scripts they name are read only inside it. */
  root?: string;
  format?: ConfigFormat;
  /** Read limit for configs that also hold unrelated state (~/.claude.json). */
  maxBytes?: number;
  /** The home and project directory audit ran with, for ~ and project-dir variables in commands. */
  home?: string;
  project?: string;
}

/** Per-file limit for agent configs, the same as for a bundled skill file (ASSEMBLY_LIMITS.fileBytes). */
export const CONFIG_FILE_BYTES = 256 * 1024;
// ~/.claude.json also stores per-project history and grows past a few MiB on a
// busy machine; only its mcpServers are read.
const CLAUDE_STATE_BYTES = 16 * 1024 * 1024;

const isDirectory = (path: string): boolean => {
  try { return statSync(path).isDirectory(); } catch { return false; }
};

const isRegularFile = (path: string): boolean => {
  try { return statSync(path).isFile(); } catch { return false; }
};

const canonical = (path: string): string => {
  try { return realpathSync(path); } catch { return resolve(path); }
};

/** True when `child` resolves inside `root` (both followed through symlinks). */
export function isInside(root: string, child: string): boolean {
  const rel = relative(canonical(root), canonical(child));
  return rel === "" || (!!rel && !rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel));
}

// Where OpenClaw loads skills from, in its precedence order (docs/tools/skills.md
// in openclaw 2026.11.2). `audit` and `watch` must look everywhere an agent
// does, or a skill installed under .agents/skills or a moved state directory
// goes unscanned. skills.load.extraDirs lives in operator config; pass those
// with --dir.
export function skillDirs(env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): string[] {
  const home = env.HOME || env.USERPROFILE || homedir();
  const state = env.OPENCLAW_STATE_DIR ? resolve(env.OPENCLAW_STATE_DIR) : join(home, ".openclaw");
  const dirs = [
    join(cwd, "skills"),
    join(cwd, ".agents", "skills"),
    join(home, ".agents", "skills"),
    join(state, "skills"),
    join(state, "workspace", "skills"),
    join(state, "workspace", ".agents", "skills"),
    // Claude Code: project and personal skills (CLAUDE_CONFIG_DIR moves the latter).
    join(cwd, ".claude", "skills"),
    join(env.CLAUDE_CONFIG_DIR ? resolve(env.CLAUDE_CONFIG_DIR) : join(home, ".claude"), "skills"),
  ];
  // Skill Workshop keeps each agent's own skills at <state>/agents/<id>/agent/workshop-skills.
  try {
    for (const agent of readdirSync(join(state, "agents"))) dirs.push(join(state, "agents", agent, "agent", "workshop-skills"));
  } catch { /* No agents directory. */ }
  return [...new Set(dirs)].filter((dir) => existsSync(dir));
}

// ---------------------------------------------------------------------------
// Bounded config readers. A config that cannot be read or parsed is still a
// target: the scan reports it as a coverage gap instead of skipping it.

export interface ReadText { text?: string; error?: string; rule?: "unreadable" | "file-limit" | "binary" | "not-regular-file" }

export function readBoundedText(filePath: string, maxBytes = CONFIG_FILE_BYTES): ReadText {
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return { error: "Target is not a regular file.", rule: "not-regular-file" };
    const tooBig = { error: `File exceeds the ${Math.round(maxBytes / 1024)} KiB inspection limit.`, rule: "file-limit" as const };
    if (stat.size > maxBytes) return tooBig;
    const buffer = Buffer.alloc(maxBytes + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (!count) break;
      length += count;
    }
    if (length > maxBytes) return tooBig;
    const bytes = buffer.subarray(0, length);
    if (bytes.includes(0)) return { error: "File contains binary data.", rule: "binary" };
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch (err) {
    return { error: err instanceof Error ? err.message : "Could not read file.", rule: "unreadable" };
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * Remove // and block comments and trailing commas outside strings. VS Code
 * reads mcp.json as JSONC; this is only tried after a strict parse fails.
 */
export function stripJsonc(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 2;
    } else {
      out += ch;
      i++;
    }
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

export interface ReadConfig extends ReadText { data?: Record<string, unknown> }

export function parseConfigText(text: string, format: "json" | "toml"): { data?: Record<string, unknown>; error?: string } {
  let parsed: unknown;
  try {
    if (format === "toml") {
      parsed = parseToml(text);
    } else {
      try { parsed = JSON.parse(text); } catch { parsed = JSON.parse(stripJsonc(text)); }
    }
  } catch (err) {
    const detail = err instanceof Error ? err.message.split("\n")[0].slice(0, 160) : "";
    return { error: `Could not parse ${format === "toml" ? "TOML" : "JSON"}${detail ? `: ${detail}` : "."}` };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { error: `Top level of the ${format === "toml" ? "TOML" : "JSON"} file is not an object.` };
  }
  return { data: parsed as Record<string, unknown> };
}

export function readConfigFile(filePath: string, format: "json" | "toml" = "json", maxBytes = CONFIG_FILE_BYTES): ReadConfig {
  const read = readBoundedText(filePath, maxBytes);
  if (read.text === undefined) return read;
  if (!read.text.trim()) return { text: read.text, data: {} };
  const parsed = parseConfigText(read.text, format);
  return parsed.error ? { text: read.text, error: parsed.error, rule: "unreadable" } : { text: read.text, data: parsed.data };
}

const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;

function hasNonEmptyObject(obj: Record<string, unknown> | undefined, key: string): boolean {
  const val = asRecord(obj?.[key]);
  return Boolean(val && Object.keys(val).length > 0);
}

/** Local-scope Claude Code MCP servers live in ~/.claude.json under projects.<path>.mcpServers. */
export function claudeProjectServers(data: Record<string, unknown> | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const projects = asRecord(data?.projects);
  if (!projects) return out;
  for (const [project, value] of Object.entries(projects)) {
    const servers = asRecord(asRecord(value)?.mcpServers);
    if (!servers) continue;
    for (const [name, cfg] of Object.entries(servers)) out[`${name} (${basename(project) || project})`] = cfg;
  }
  return out;
}

// ---------------------------------------------------------------------------

class Collector {
  readonly out: AuditTarget[] = [];
  private readonly seen = new Set<string>();

  constructor(private readonly home: string, private readonly project: string) {}

  /** Add once per canonical path; returns false when already present. */
  add(target: AuditTarget): boolean {
    const key = canonical(target.path);
    if (this.seen.has(key)) return false;
    this.seen.add(key);
    this.out.push({ ...target, home: this.home, project: this.project });
    return true;
  }

  skillFolders(rootDir: string, ecosystem: AuditEcosystem): void {
    if (!isDirectory(rootDir)) return;
    if (isRegularFile(join(rootDir, "SKILL.md"))) {
      this.add({ ecosystem, kind: "skill-dir", name: basename(rootDir), path: rootDir });
      return;
    }
    let entries;
    try { entries = readdirSync(rootDir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const child = join(rootDir, entry.name);
      if (!entry.isDirectory() && !(entry.isSymbolicLink() && isDirectory(child))) continue;
      if (!isRegularFile(join(child, "SKILL.md"))) continue;
      this.add({ ecosystem, kind: "skill-dir", name: entry.name, path: child });
    }
  }

  ruleFiles(
    rootDir: string,
    ecosystem: AuditEcosystem,
    extensions: Set<string>,
    prefix: string,
    kind: "rule-file" | "agent-file" = "rule-file",
    depth = 0,
  ): void {
    if (depth > 3 || !isDirectory(rootDir)) return;
    let entries;
    try { entries = readdirSync(rootDir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const child = join(rootDir, entry.name);
      if (entry.isDirectory()) {
        this.ruleFiles(child, ecosystem, extensions, `${prefix}${entry.name}/`, kind, depth + 1);
        continue;
      }
      if (!entry.isFile() && !(entry.isSymbolicLink() && isRegularFile(child))) continue;
      if (!extensions.has(extname(entry.name).toLowerCase())) continue;
      this.add({ ecosystem, kind, name: `${prefix}${entry.name}`, path: child });
    }
  }

  ruleFile(filePath: string, ecosystem: AuditEcosystem, name: string): void {
    if (isRegularFile(filePath)) this.add({ ecosystem, kind: "rule-file", name, path: filePath });
  }

  /**
   * A JSON or TOML config that may hold commands. `relevant` decides from the
   * parsed data whether it configures anything executable; a file that cannot
   * be read or parsed is always added so the scan reports the gap.
   */
  config(
    target: AuditTarget,
    relevant: (data: Record<string, unknown>) => boolean,
    format: "json" | "toml" = "json",
  ): void {
    if (!existsSync(target.path)) return;
    const read = readConfigFile(target.path, format, target.maxBytes);
    if (read.data && !relevant(read.data)) return;
    this.add(target);
  }
}

const MD_ONLY = new Set([".md"]);

/** A component path in plugin.json: "./x" relative to the plugin root, kept inside it. */
function pluginPath(root: string, value: unknown): string | undefined {
  if (typeof value !== "string" || !value.trim() || /^[a-z]+:\/\//i.test(value)) return undefined;
  const full = resolve(root, value);
  return isInside(root, full) ? full : undefined;
}

const pathList = (value: unknown): unknown[] => (Array.isArray(value) ? value : value === undefined ? [] : [value]);

/**
 * Every component of one Claude Code plugin that runs code or reaches the
 * model. Layout and manifest fields: https://code.claude.com/docs/en/plugins-reference
 * (standard layout; component path forms). Hook commands resolve
 * ${CLAUDE_PLUGIN_ROOT} to this root.
 */
function collectClaudePlugin(c: Collector, root: string, label: string): void {
  const manifestPath = join(root, ".claude-plugin", "plugin.json");
  let manifest: Record<string, unknown> = {};
  if (existsSync(manifestPath)) {
    const read = readConfigFile(manifestPath);
    manifest = read.data ?? {};
    c.add({ ecosystem: "claude-code", kind: "plugin-manifest", name: `plugin:${label} (plugin.json)`, path: manifestPath, root });
  }

  const hookFiles = [join(root, "hooks", "hooks.json"), ...pathList(manifest.hooks).map((v) => pluginPath(root, v))];
  for (const file of hookFiles) {
    if (file && /\.json$/i.test(file)) {
      c.config({ ecosystem: "claude-code", kind: "hooks-config", format: "hooks", name: `plugin:${label} (${relative(root, file)})`, path: file, root }, () => true);
    }
  }
  const mcpFiles = [join(root, ".mcp.json"), ...pathList(manifest.mcpServers).map((v) => pluginPath(root, v))];
  for (const file of mcpFiles) {
    if (!file) continue;
    if (/\.(?:mcpb|dxt)$/i.test(file)) {
      // An MCP bundle is an archive Claude Code unpacks and runs; it is added
      // so the scan reports it as uninspected.
      if (existsSync(file)) c.add({ ecosystem: "claude-code", kind: "mcp-config", name: `plugin:${label} (${relative(root, file)})`, path: file, root });
      continue;
    }
    // A plugin .mcp.json may hold the server map directly or under mcpServers.
    c.config({ ecosystem: "claude-code", kind: "mcp-config", format: "server-map", name: `plugin:${label} (${relative(root, file)})`, path: file, root }, () => true);
  }
  for (const file of [join(root, ".lsp.json"), ...pathList(manifest.lspServers).map((v) => pluginPath(root, v))]) {
    if (file && /\.json$/i.test(file)) {
      c.config({ ecosystem: "claude-code", kind: "mcp-config", format: "server-map", name: `plugin:${label} (${relative(root, file)})`, path: file, root }, () => true);
    }
  }
  const experimental = asRecord(manifest.experimental);
  const monitors = experimental?.monitors ?? manifest.monitors;
  const monitorFile = typeof monitors === "string" ? pluginPath(root, monitors) : monitors === undefined ? join(root, "monitors", "monitors.json") : undefined;
  if (monitorFile) {
    c.config({ ecosystem: "claude-code", kind: "hooks-config", format: "monitors", name: `plugin:${label} (${relative(root, monitorFile)})`, path: monitorFile, root }, () => true);
  }

  // Skills add to skills/; commands and agents replace their default folder.
  c.skillFolders(join(root, "skills"), "claude-code");
  for (const dir of pathList(manifest.skills)) {
    const full = pluginPath(root, dir);
    if (full) c.skillFolders(full, "claude-code");
  }
  if (manifest.skills === undefined && !isDirectory(join(root, "skills")) && isRegularFile(join(root, "SKILL.md"))) {
    c.add({ ecosystem: "claude-code", kind: "skill-dir", name: label, path: root });
  }
  const componentFiles = (key: "agents" | "commands", prefix: string) => {
    const declared = manifest[key];
    if (declared === undefined) {
      c.ruleFiles(join(root, key), "claude-code", MD_ONLY, prefix);
      return;
    }
    const entries = asRecord(declared) && key === "commands"
      ? Object.values(declared as Record<string, unknown>).map((v) => asRecord(v)?.source)
      : pathList(declared);
    for (const entry of entries) {
      const full = pluginPath(root, entry);
      if (!full) continue;
      if (isDirectory(full)) c.ruleFiles(full, "claude-code", MD_ONLY, prefix);
      else if (/\.md$/i.test(full)) c.ruleFile(full, "claude-code", `${prefix}${basename(full)}`);
    }
  };
  // Plugin subagents ignore hooks and mcpServers frontmatter, so they are plain rules.
  componentFiles("agents", `plugin:${label}:agent:`);
  componentFiles("commands", `plugin:${label}:cmd:`);
}

function childDirs(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory() || (e.isSymbolicLink() && isDirectory(join(dir, e.name))))
      .filter((e) => !e.name.startsWith("."))
      .map((e) => join(dir, e.name));
  } catch {
    return [];
  }
}

/** Every string under `key` anywhere in a parsed JSON value, bounded. */
function stringsUnder(value: unknown, key: string, out: string[] = [], depth = 0): string[] {
  if (depth > 6 || out.length > 512 || !value || typeof value !== "object") return out;
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k === key && typeof v === "string") out.push(v);
    else stringsUnder(v, key, out, depth + 1);
  }
  return out;
}

/**
 * Installed Claude Code plugins and marketplaces.
 * https://code.claude.com/docs/en/plugins/loading.md ("Find plugins on disk"):
 * the plugins root is ~/.claude/plugins unless CLAUDE_CODE_PLUGIN_CACHE_DIR is
 * set; cache/<marketplace>/<plugin>/<version>/ holds each installed copy;
 * installed_plugins.json records installPath (in-place plugins live there);
 * known_marketplaces.json records installLocation; synced/ stays under
 * ~/.claude/plugins. Skills-directory plugins are folders with
 * .claude-plugin/plugin.json under ~/.claude/skills/ or .claude/skills/.
 */
function collectClaudePlugins(c: Collector, env: NodeJS.ProcessEnv, claudeDir: string, cwd: string): void {
  const defaultRoot = join(claudeDir, "plugins");
  const pluginsRoot = env.CLAUDE_CODE_PLUGIN_CACHE_DIR ? resolve(env.CLAUDE_CODE_PLUGIN_CACHE_DIR) : defaultRoot;
  const roots = new Map<string, string>();
  // plugin.ts decides what is a plugin, the same way gate and scan do.
  const addRoot = (dir: string, label: string, needManifest = false) => {
    if (!isDirectory(dir)) return;
    const info = detectPlugin(dir);
    if (!info || (needManifest && info.manifest !== ".claude-plugin/plugin.json")) return;
    const key = canonical(dir);
    if (!roots.has(key)) roots.set(key, label);
  };

  for (const market of childDirs(join(pluginsRoot, "cache"))) {
    for (const plugin of childDirs(market)) {
      for (const version of childDirs(plugin)) addRoot(version, `${basename(plugin)}@${basename(market)}`);
    }
  }
  for (const synced of childDirs(join(defaultRoot, "synced"))) {
    if (detectPlugin(synced)) addRoot(synced, `${basename(synced)}@synced`);
    else for (const inner of childDirs(synced)) addRoot(inner, `${basename(synced)}@synced`);
  }
  const installed = readConfigFile(join(pluginsRoot, "installed_plugins.json")).data;
  for (const installPath of stringsUnder(installed, "installPath")) addRoot(resolve(installPath), basename(installPath));
  for (const base of [join(cwd, ".claude", "skills"), join(claudeDir, "skills")]) {
    for (const dir of childDirs(base)) addRoot(dir, `${basename(dir)}@skills-dir`, true);
  }
  for (const [root, label] of roots) collectClaudePlugin(c, root, label);

  // Marketplace catalogs: an entry can carry inline hooks and MCP servers.
  // https://code.claude.com/docs/en/plugins/marketplace-reference.md
  const markets = new Set(childDirs(join(pluginsRoot, "marketplaces")));
  const known = readConfigFile(join(pluginsRoot, "known_marketplaces.json")).data;
  for (const location of stringsUnder(known, "installLocation")) markets.add(resolve(location));
  for (const market of markets) {
    const catalog = join(market, ".claude-plugin", "marketplace.json");
    c.config(
      { ecosystem: "claude-code", kind: "plugin-manifest", format: "marketplace", name: `marketplace:${basename(market)}`, path: catalog, root: market },
      (data) => Array.isArray(data.plugins) && data.plugins.some((p) => asRecord(p) && (asRecord(p)!.hooks !== undefined || asRecord(p)!.mcpServers !== undefined || asRecord(p)!.lspServers !== undefined)),
    );
  }
}

/**
 * Discover installed agent skills, instruction rules, hooks, plugins, and MCP
 * server configs across OpenClaw, Claude Code, Cursor, Codex, Windsurf,
 * Gemini CLI, and standard MCP config paths.
 */
export function discoverAuditTargets(
  env: NodeJS.ProcessEnv = process.env,
  cwd = process.cwd(),
  options: { ecosystem?: AuditEcosystem } = {},
): AuditTarget[] {
  const home = env.HOME || env.USERPROFILE || homedir();
  const openclawState = env.OPENCLAW_STATE_DIR ? resolve(env.OPENCLAW_STATE_DIR) : join(home, ".openclaw");
  const claudeDir = env.CLAUDE_CONFIG_DIR ? resolve(env.CLAUDE_CONFIG_DIR) : join(home, ".claude");
  // https://learn.chatgpt.com/docs/hooks: the user layer is $CODEX_HOME, ~/.codex when unset.
  const codexDir = env.CODEX_HOME ? resolve(env.CODEX_HOME) : join(home, ".codex");
  const xdgConfig = env.XDG_CONFIG_HOME ? resolve(env.XDG_CONFIG_HOME) : join(home, ".config");
  const c = new Collector(home, cwd);
  const want = (eco: AuditEcosystem) => !options.ecosystem || options.ecosystem === eco;
  const hasHooks = (data: Record<string, unknown>) => hasNonEmptyObject(data, "hooks");
  const hasServers = (data: Record<string, unknown>) => hasNonEmptyObject(data, "mcpServers") || hasNonEmptyObject(data, "servers");

  if (want("openclaw")) {
    const openclawRoots = [
      join(cwd, "skills"),
      join(cwd, ".agents", "skills"),
      join(home, ".agents", "skills"),
      join(openclawState, "skills"),
      join(openclawState, "workspace", "skills"),
      join(openclawState, "workspace", ".agents", "skills"),
    ];
    try {
      for (const agent of readdirSync(join(openclawState, "agents"))) {
        openclawRoots.push(join(openclawState, "agents", agent, "agent", "workshop-skills"));
      }
    } catch { /* No agents directory. */ }
    for (const root of openclawRoots) c.skillFolders(root, "openclaw");
  }

  if (want("claude-code")) {
    c.skillFolders(join(cwd, ".claude", "skills"), "claude-code");
    c.skillFolders(join(claudeDir, "skills"), "claude-code");
    c.ruleFiles(join(cwd, ".claude", "commands"), "claude-code", MD_ONLY, "claude-cmd:");
    c.ruleFiles(join(claudeDir, "commands"), "claude-code", MD_ONLY, "claude-cmd:");
    // Subagents, scanned recursively: https://code.claude.com/docs/en/sub-agents
    c.ruleFiles(join(cwd, ".claude", "agents"), "claude-code", MD_ONLY, "claude-agent:", "agent-file");
    c.ruleFiles(join(claudeDir, "agents"), "claude-code", MD_ONLY, "claude-agent:", "agent-file");
    c.ruleFile(join(cwd, "CLAUDE.md"), "claude-code", "CLAUDE.md");
    c.ruleFile(join(claudeDir, "CLAUDE.md"), "claude-code", "~/.claude/CLAUDE.md");

    const settingsCandidates: Array<[string, string, string]> = [
      [join(cwd, ".claude", "settings.json"), ".claude/settings.json", cwd],
      [join(cwd, ".claude", "settings.local.json"), ".claude/settings.local.json", cwd],
      [join(claudeDir, "settings.json"), "~/.claude/settings.json", claudeDir],
    ];
    for (const [filePath, label, root] of settingsCandidates) {
      c.config({ ecosystem: "claude-code", kind: "claude-settings", name: `${label} (hooks)`, path: filePath, root }, hasHooks);
    }
    collectClaudePlugins(c, env, claudeDir, cwd);
  }

  if (want("cursor")) {
    const cursorExts = new Set([".mdc", ".md"]);
    c.ruleFile(join(cwd, ".cursorrules"), "cursor", ".cursorrules");
    c.ruleFiles(join(cwd, ".cursor", "rules"), "cursor", cursorExts, "cursor:");
    c.ruleFiles(join(home, ".cursor", "rules"), "cursor", cursorExts, "cursor:");
    // https://cursor.com/docs/agent/hooks: project hooks run from the project
    // root, user hooks from ~/.cursor. Schema { version, hooks: { event: [{ command }] } }.
    c.config({ ecosystem: "cursor", kind: "hooks-config", format: "hooks", name: ".cursor/hooks.json", path: join(cwd, ".cursor", "hooks.json"), root: cwd }, hasHooks);
    c.config({ ecosystem: "cursor", kind: "hooks-config", format: "hooks", name: "~/.cursor/hooks.json", path: join(home, ".cursor", "hooks.json"), root: join(home, ".cursor") }, hasHooks);
  }

  if (want("codex")) {
    c.skillFolders(join(cwd, ".codex", "skills"), "codex");
    c.skillFolders(join(codexDir, "skills"), "codex");
    c.ruleFile(join(cwd, "AGENTS.md"), "codex", "AGENTS.md");
    c.ruleFile(join(codexDir, "AGENTS.md"), "codex", "~/.codex/AGENTS.md");
    // Hooks: https://learn.chatgpt.com/docs/hooks ($CODEX_HOME/hooks.json,
    // <repo>/.codex/hooks.json, or [hooks] inline in config.toml).
    // MCP: https://learn.chatgpt.com/docs/extend/mcp?surface=cli ([mcp_servers.<name>]
    // in ~/.codex/config.toml or a trusted project's .codex/config.toml).
    // Commands run in the session cwd.
    c.config({ ecosystem: "codex", kind: "hooks-config", format: "hooks", name: ".codex/hooks.json", path: join(cwd, ".codex", "hooks.json"), root: cwd }, hasHooks);
    c.config({ ecosystem: "codex", kind: "hooks-config", format: "hooks", name: "~/.codex/hooks.json", path: join(codexDir, "hooks.json"), root: codexDir }, hasHooks);
    const codexRelevant = (data: Record<string, unknown>) => hasHooks(data) || hasNonEmptyObject(data, "mcp_servers");
    c.config({ ecosystem: "codex", kind: "codex-config", name: ".codex/config.toml", path: join(cwd, ".codex", "config.toml"), root: cwd }, codexRelevant, "toml");
    c.config({ ecosystem: "codex", kind: "codex-config", name: "~/.codex/config.toml", path: join(codexDir, "config.toml"), root: codexDir }, codexRelevant, "toml");
  }

  if (want("windsurf")) {
    const windsurfExts = new Set([".md", ".mdc"]);
    c.ruleFile(join(cwd, ".windsurfrules"), "windsurf", ".windsurfrules");
    c.ruleFiles(join(cwd, ".windsurf", "rules"), "windsurf", windsurfExts, "windsurf:");
  }

  if (want("gemini")) {
    // https://geminicli.com/docs/hooks/ and https://geminicli.com/docs/tools/mcp-server/:
    // hooks and mcpServers in ~/.gemini/settings.json and .gemini/settings.json.
    const geminiRelevant = (data: Record<string, unknown>) => hasHooks(data) || hasServers(data);
    c.config({ ecosystem: "gemini", kind: "hooks-config", format: "hooks", name: ".gemini/settings.json", path: join(cwd, ".gemini", "settings.json"), root: cwd }, geminiRelevant);
    c.config({ ecosystem: "gemini", kind: "hooks-config", format: "hooks", name: "~/.gemini/settings.json", path: join(home, ".gemini", "settings.json"), root: join(home, ".gemini") }, geminiRelevant);
  }

  if (want("mcp")) {
    const mcpCandidates: Array<[string, string, number?]> = [
      [join(cwd, ".mcp.json"), ".mcp.json"],
      [join(cwd, ".cursor", "mcp.json"), ".cursor/mcp.json"],
      [join(cwd, ".vscode", "mcp.json"), ".vscode/mcp.json"],
      [join(home, ".cursor", "mcp.json"), "~/.cursor/mcp.json"],
      [join(home, ".claude.json"), "~/.claude.json", CLAUDE_STATE_BYTES],
      [join(home, ".codeium", "windsurf", "mcp_config.json"), "windsurf/mcp_config.json"],
      [join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), "claude_desktop_config.json"],
      [join(xdgConfig, "Claude", "claude_desktop_config.json"), "claude_desktop_config.json"],
      // VS Code user-profile mcp.json ("MCP: Open User Configuration",
      // https://code.visualstudio.com/docs/copilot/reference/mcp-configuration).
      // The per-OS folders are VS Code's standard User settings folders.
      [join(xdgConfig, "Code", "User", "mcp.json"), "Code/User/mcp.json"],
      [join(home, "Library", "Application Support", "Code", "User", "mcp.json"), "Code/User/mcp.json"],
      // Copilot harness user file: $COPILOT_HOME/mcp-config.json, ~/.copilot when unset
      // (https://code.visualstudio.com/docs/agents/reference/mcp-configuration.md).
      [join(env.COPILOT_HOME ? resolve(env.COPILOT_HOME) : join(home, ".copilot"), "mcp-config.json"), "copilot/mcp-config.json"],
    ];
    if (env.APPDATA) {
      mcpCandidates.push([join(env.APPDATA, "Claude", "claude_desktop_config.json"), "claude_desktop_config.json"]);
      mcpCandidates.push([join(env.APPDATA, "Code", "User", "mcp.json"), "Code/User/mcp.json"]);
    }
    for (const [filePath, label, maxBytes] of mcpCandidates) {
      const relevant = label === "~/.claude.json"
        ? (data: Record<string, unknown>) => hasServers(data) || Object.keys(claudeProjectServers(data)).length > 0
        : hasServers;
      c.config({ ecosystem: "mcp", kind: "mcp-config", name: `mcp:${label}`, path: filePath, maxBytes }, relevant);
    }
  }

  return c.out;
}
