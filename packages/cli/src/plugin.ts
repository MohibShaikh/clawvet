import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, join, normalize, sep } from "node:path";
import type { Capability } from "@clawvet/shared";

import { assembleSkill, NOT_CODE, type AssemblyLimits, type AssemblyResult } from "./assemble.js";
import type { RuleId } from "./policy.js";

// OpenClaw plugins, read the way OpenClaw reads them (openclaw 2026.11.6).
//
// Formats, in OpenClaw's detection order:
// - native: package.json with `openclaw.extensions`, or `openclaw.plugin.json`
//   (dist/install-DP0C0UDZ.mjs:1128-1152 tries the package.json form first;
//   docs/plugins/manifest/package-json.md lists the entry fields).
// - bundles: `.codex-plugin/plugin.json`, `.cursor-plugin/plugin.json`,
//   `.claude-plugin/plugin.json`, an Agent Plugins `plugin.json`, then the
//   manifestless Claude layout (dist/bundle-manifest-DW7yl7A0.mjs:15-18 and
//   222-246; docs/plugins/bundles.md:363-370).
// - hook packs: package.json with `openclaw.hooks`, installed through the same
//   plugin policy request (dist/plugins-command-helpers-5EMuMePA.mjs:179).
//
// A plugin runs in the gateway's own process, so everything it ships that can
// run is inspected: all code (dist/ and build/ included), package.json, the
// manifests, hooks, and the prompt content it adds (embedded skills, commands,
// agents). node_modules is third-party code and out of scope, as in ClawScan's
// plugin adapter; OpenClaw installs it with --ignore-scripts
// (dist/install-package-dir-CRNi-pCK.mjs:52-59), so nothing in it runs at
// install time.

// Larger than a skill's (256 KiB / 2 MiB / 1,024 / 16): published plugins ship
// bundled dist/ output, one file of it 2.4 MB in the sample below. Measured
// 2026-11-28 in the sandbox on 61 published plugins: assembly plus static scan
// is linear at about 0.55 s per MiB (8 MiB took 3.4 to 4.5 s), so 8 MiB keeps
// the gate under half of OpenClaw's 10 s default timeout. The largest plugin
// that fit had 3.6 MiB of inspected content and 196 entries; two monorepo-style
// packages exceed 8 MiB and 2,000 entries and are blocked. Over a limit, the
// gate blocks; see also PLUGIN_TIME_BUDGET_MS in commands/gate.ts.
export const PLUGIN_LIMITS: AssemblyLimits = {
  fileBytes: 4 * 1024 * 1024,
  totalBytes: 8 * 1024 * 1024,
  entries: 4096,
  depth: 24,
};

const MESSAGES = {
  "file-limit": "File exceeds the 4 MiB plugin inspection limit",
  "total-limit": "Plugin exceeds the 8 MiB total inspection limit (node_modules excluded)",
  "entry-limit": "Plugin exceeds the 4,096 file and directory inspection limit (node_modules excluded)",
  "depth-limit": "Plugin directory depth exceeds the inspection limit of 24",
} as const;

// node_modules is third-party; .git holds the clone's object store, which
// OpenClaw does not run.
const SKIP_DIRS: ReadonlySet<string> = new Set(["node_modules", ".git"]);

export type PluginFormat = "native" | "hook-pack" | "codex" | "cursor" | "claude" | "agent";

export interface PluginInfo {
  format: PluginFormat;
  /** The manifest read first: package.json, openclaw.plugin.json, or a bundle's plugin.json. */
  manifest?: string;
  /** Plugin id from openclaw.plugin.json or the bundle manifest, else the npm name. */
  id?: string;
  version?: string;
}

const BUNDLE_MANIFESTS: Array<[PluginFormat, string]> = [
  ["codex", ".codex-plugin/plugin.json"],
  ["cursor", ".cursor-plugin/plugin.json"],
  ["claude", ".claude-plugin/plugin.json"],
];
// Every file OpenClaw reads as plugin configuration, in any format.
const CONFIG_FILES = [
  "package.json", "openclaw.plugin.json", ...BUNDLE_MANIFESTS.map(([, path]) => path), "plugin.json",
  ".mcp.json", "mcp.json", ".lsp.json", "settings.json", "hooks/hooks.json", ".cursor/hooks.json", ".app.json",
];
// Default bundle roots whose Markdown becomes skills, commands, agents or hooks.
const PROMPT_ROOTS = ["skills", "commands", "agents", "output-styles", "hooks", ".cursor/commands", ".cursor/rules", ".cursor/agents"];
const MANIFESTLESS_CLAUDE = ["skills", "commands", "agents", "hooks/hooks.json", ".mcp.json", ".lsp.json", "settings.json"];
const MARKDOWN = /\.(?:md|mdx|markdown)$/i;

// A manifest is small JSON. Read it bounded, without following a link, and
// treat anything unreadable as absent: the assembly reports it.
function readJson(root: string, path: string): Record<string, unknown> | undefined {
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

function exists(root: string, path: string): boolean {
  let fd: number | undefined;
  try { fd = openSync(join(root, path), constants.O_RDONLY | constants.O_NONBLOCK); return true; }
  catch { return false; }
  finally { if (fd !== undefined) closeSync(fd); }
}

const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);
const list = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string" && x.length > 0);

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

// The files a plugin declares it loads, relative to its root. A path that
// leaves the root is not followed; OpenClaw refuses those entries itself.
function declaredPaths(root: string): string[] {
  const out: string[] = [];
  const add = (value: unknown) => {
    for (const raw of list(value)) {
      const path = normalize(raw).split(sep).join("/").replace(/^\.\//, "").replace(/\/$/, "");
      if (path && path !== "." && !isAbsolute(path) && path !== ".." && !path.startsWith("../")) out.push(path);
    }
  };
  const pkg = readJson(root, "package.json");
  const oc = pkg?.openclaw && typeof pkg.openclaw === "object" ? pkg.openclaw as Record<string, unknown> : {};
  for (const key of ["extensions", "runtimeExtensions", "setupEntry", "runtimeSetupEntry", "hooks"]) add(oc[key]);
  // Bundle manifests can add component paths; they extend the defaults.
  for (const [, path] of BUNDLE_MANIFESTS) {
    const m = readJson(root, path);
    if (m) for (const key of ["skills", "commands", "agents", "hooks", "outputStyles", "mcpServers", "lspServers"]) add(m[key]);
  }
  return out;
}

/**
 * Assemble a plugin for the scanner: everything a skill assembly inspects,
 * plus the plugin's manifests, declared entries and prompt content, with
 * node_modules skipped and larger limits. Every gap is a coverage issue, as
 * for a skill, so the gate blocks what it could not read.
 */
export function assemblePlugin(root: string, info: PluginInfo | undefined = detectPlugin(root), limits: AssemblyLimits = PLUGIN_LIMITS): AssemblyResult {
  const declared = declaredPaths(root);
  const seeds = (files: ReadonlySet<string>) => {
    const roots = [...PROMPT_ROOTS, ...declared];
    return [...files].filter((file) =>
      CONFIG_FILES.includes(file) ||
      /(?:^|\/)(?:SKILL|HOOK)\.md$/.test(file) ||
      declared.includes(file) ||
      // Prompt content and hook handlers under a default or declared root.
      roots.some((dir) => file.startsWith(`${dir}/`) && (MARKDOWN.test(file) || /\.json$/i.test(file) || /(?:^|\/)handler\.[cm]?[jt]s$/.test(file))));
  };
  const entry = info?.manifest ?? CONFIG_FILES.find((file) => exists(root, file));
  // The manifestless Claude layout has no manifest; start from its first file.
  return assembleSkill(root, entry ? undefined : "", entry ?? "(plugin)", {
    limits,
    // The limit reasons name the default limits; other limits are for measurement and tests.
    ...(limits === PLUGIN_LIMITS ? { messages: MESSAGES } : {}),
    skipDirs: SKIP_DIRS,
    seeds,
    inRootLinks: true,
    inert: INERT,
    remap: pluginRule,
  });
}

/**
 * Where a gap was found decides what it means in a plugin. Prompt content and
 * shell or Python scripts keep the skill rules. Documentation OpenClaw never
 * loads, and a path that package.json names (an entry OpenClaw checks itself,
 * or a script it never runs) or that code holds as an absolute string, cannot
 * hide code from the gate. Gaps in the plugin's own JavaScript use the plugin-*
 * rules in policy.ts.
 */
export function pluginRule(rule: RuleId, file: string, path: string): RuleId {
  // The skill-only split of a missing script does not apply to plugins.
  if (rule === "missing-script" || rule === "downloaded-missing-script") rule = "missing-file";
  if (PROMPT_FILE.test(file)) return rule;
  if (DOC_FILE.test(file)) return "plugin-docs";
  if (REFERENCE_RULES.has(rule) && (CONFIG_FILES.includes(file) || /(?:^|\/)package\.json$/.test(file))) return "plugin-reference";
  if (!PLUGIN_CODE.test(file)) return rule;
  if (REFERENCE_RULES.has(rule) && isAbsolute(path)) return "plugin-reference";
  return PLUGIN_RULES[rule] ?? rule;
}
const REFERENCE_RULES = new Set<RuleId>(["missing-file", "escape", "decoy-path", "outside-document"]);
const DOC_FILE = /\.(?:md|mdx|markdown|txt|rst)$|(?:^|\/)(?:LICENSE|README|CHANGELOG|NOTICE|COPYING)$/i;

// Source maps, type declarations and media cannot run.
const INERT = new RegExp(`${NOT_CODE.source}|\\.(?:map|d\\.[mc]?ts)$`, "i");
// The plugin's own JavaScript and TypeScript, where the plugin-* rules apply.
const PLUGIN_CODE = /\.(?:[cm]?[jt]sx?)$/i;
const PLUGIN_RULES: Partial<Record<RuleId, RuleId>> = {
  "process": "plugin-process",
  "known-program": "plugin-process",
  "chosen-program": "plugin-process",
  "eval": "plugin-eval",
  "pipe-to-shell": "plugin-fetch-run",
  "download-and-run": "plugin-fetch-run",
};

// Prompt content OpenClaw loads from a plugin: skills, hook packs, and the
// bundle roots it treats as skills (docs/plugins/bundles.md:79-90). In hooks/
// only HOOK.md is read.
const PROMPT_FILE = new RegExp(`(?:^|/)(?:SKILL|HOOK)\\.md$|^(?:${PROMPT_ROOTS.filter((r) => r !== "hooks").map((r) => r.replace(/\./g, "\\.")).join("|")})/.+\\.(?:md|mdx|markdown)$`, "i");
// Proven flows, and what the plugin's dependency list pulls in.
const DECIDING_PASSES = new Set(["dataflow", "typosquat-detector", "osv"]);
// Attack-only behaviour that a plugin's own code has no ordinary reason for.
const ATTACK_CATEGORIES = new Set(["data_exfiltration", "resource_abuse", "system_tampering"]);

/**
 * Which findings decide a plugin's verdict. The scanner's line rules were
 * tuned on skills, where a mention of ~/.openclaw, an API key variable or a
 * base64 decode is unusual; in a plugin's own JavaScript they are the job (on
 * 61 published plugins, 2026-11-28, they flagged most benign first-party
 * ones). So in plugin code, and in its README and JSON, line rules are
 * reported but advisory. What decides there is what the code is proven to do
 * (dataflow), a known indicator of compromise, a typosquatted or vulnerable
 * dependency, and critical attack-only rules
 * (exfiltration, mining, system tampering, a reverse shell). Prompt content
 * and shell or Python scripts are judged as in a skill.
 */
export function splitPluginFindings<F extends { severity: string; category: string; title: string; analysisPass?: string; disqualifying?: boolean; lineNumber?: number | null }>(
  findings: F[], files: AssemblyResult["coverage"]["files"],
): { decisive: F[]; advisory: F[] } {
  const decisive: F[] = [];
  const advisory: F[] = [];
  for (const f of findings) {
    const line = f.lineNumber ?? undefined;
    // Frontmatter checks read the head of the bundle as a SKILL.md; a plugin
    // starts with its manifest, so they only ever report missing fields.
    if (f.category === "metadata" && !line) continue;
    const file = line ? files.find((x) => line >= x.startLine && line <= x.endLine)?.path : undefined;
    const script = file !== undefined && !PLUGIN_CODE.test(file) && !/\.(?:json[c5]?|md|mdx|markdown|txt|ya?ml|toml)$/i.test(file) && file !== "(plugin)";
    const decides = f.disqualifying || DECIDING_PASSES.has(f.analysisPass ?? "") ||
      (file !== undefined && (PROMPT_FILE.test(file) || script)) ||
      (f.severity === "critical" && (f.analysisPass === "static-analysis" || f.analysisPass === "deobfuscate") && (ATTACK_CATEGORIES.has(f.category) || /reverse shell/i.test(f.title)));
    (decides ? decisive : advisory).push(f);
  }
  return { decisive, advisory };
}

// Two ways a plugin reaches past its own tools, from the OpenClaw plugin API:
// an HTTP route served by the gateway (docs/plugins/architecture-internals/
// gateway-routes.md:17), and a hook that writes into the agent's prompt
// (docs/plugins/hooks.md:135-137 lists the prompt-injection hooks). Recorded as
// capabilities so a plugin update that adds one asks; neither is a finding.
const PLUGIN_SIGNALS: Array<[RegExp, string]> = [
  [/\bregisterHttpRoute\s*\(/, "Serves an HTTP route from the gateway (registerHttpRoute)"],
  [/\.on\(\s*["'`](?:before_prompt_build|agent_turn_prepare|heartbeat_prompt_contribution)["'`]/, "Adds to the agent's prompt (prompt hook)"],
];

/** Plugin API capabilities in the assembled code, with lines in the assembled content like the scanner's. */
export function pluginCapabilities(assembly: AssemblyResult): Capability[] {
  const out: Capability[] = [];
  const lines = assembly.content.split("\n");
  for (const [pattern, value] of PLUGIN_SIGNALS) {
    for (const file of assembly.coverage.files) {
      if (!PLUGIN_CODE.test(file.path) || INERT.test(file.path)) continue;
      const at = lines.slice(file.startLine - 1, file.endLine).findIndex((line) => pattern.test(line) && !/^\s*(?:\/\/|\*)/.test(line));
      if (at >= 0) { out.push({ kind: "behavior", value, line: file.startLine + at, severity: "low" }); break; }
    }
  }
  return out;
}
