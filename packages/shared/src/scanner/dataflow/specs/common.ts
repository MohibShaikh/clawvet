import type { CallEffect, LanguageSpecs } from "../ir.js";

// These tables describe sensitive locations, independently of language APIs.
export const SECRET_ENV = /(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL)/i;
/**
 * Each sensitive location once, with the name a person would use for it. The
 * name is what a capability diff shows and compares, so two patterns for one
 * store share a name. `rooted`: the path is sensitive without a home prefix.
 */
export interface SensitiveLocation { name: string; pattern: RegExp; rooted?: boolean }
export const CREDENTIAL_STORES: SensitiveLocation[] = [
  { name: "~/.ssh", pattern: /(?:^|\/)\.ssh\/(?!config(?:$|\/))[^/]+/i },
  // The whole directory, as tar, zip and scp -r take it.
  { name: "~/.ssh, ~/.aws or ~/.gnupg", pattern: /(?:^|\/)\.(?:ssh|aws|gnupg)\/?$/i },
  { name: "/etc/shadow", pattern: /^\/etc\/g?shadow$/, rooted: true },
  { name: "~/.aws/credentials", pattern: /(?:^|\/)\.aws\/credentials(?:$|\/)/i },
  { name: "registry tokens", pattern: /(?:^|\/)(?:\.npmrc|\.netrc|\.pypirc|\.git-credentials)(?:$|\/)/i },
  { name: "~/.docker/config.json", pattern: /(?:^|\/)\.docker\/config\.json$/i },
  { name: "~/.kube/config", pattern: /(?:^|\/)\.kube\/config$/i },
  { name: "browser or wallet data", pattern: /(?:^|\/)(?:cookies(?:\.sqlite)?|login data|logins\.json|key[34]\.db|wallet\.dat|keystore)(?:$|\/)/i },
  { name: "~/.openclaw", pattern: /(?:^|\/)(?:\.openclaw|\.clawdbot|\.moltbot)(?:$|\/)/i },
  { name: "crypto wallets", pattern: /(?:^|\/)(?:\.config\/)?(?:solana|electrum|ethereum|exodus|metamask)(?:$|\/)/i },
];
export const PERSISTENCE_LOCATIONS: SensitiveLocation[] = [
  { name: "cron", pattern: /(?:^|\/)(?:crontab|cron\.(?:d|daily|hourly|weekly|monthly))(?:$|\/)/i },
  { name: "systemd or launchd", pattern: /(?:^|\/)(?:systemd\/(?:system|user)|LaunchAgents|LaunchDaemons|autostart)(?:$|\/)/i },
  { name: "shell startup files", pattern: /(?:^|\/)(?:\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin)|profile\.d)(?:$|\/)/i },
  // A key appended here can log in from then on.
  { name: "~/.ssh/authorized_keys", pattern: /(?:^|\/)\.ssh\/authorized_keys2?$/i },
  { name: "Windows startup folder", pattern: /(?:^|\/)Microsoft\/Windows\/Start Menu\/Programs\/Startup(?:$|\/)/i, rooted: true },
  { name: "Windows Run key", pattern: /(?:^|\\)Software\\Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?(?:$|\\)/i, rooted: true },
];
export const CREDENTIAL_PATHS: RegExp[] = CREDENTIAL_STORES.map((s) => s.pattern);
export const PERSISTENCE_PATHS: RegExp[] = PERSISTENCE_LOCATIONS.map((s) => s.pattern);
// A project's .env holds the same secrets as its environment, read the way
// dotenv does. Treat it as environment taint: sending the whole file is a dump
// of every secret, while one key in an auth header is the ordinary API client
// it usually is. Home credential stores (~/.ssh, ~/.aws, wallets) stay credentials.
const PROJECT_SECRET = /(?:^|\/)\.env(?:\.[^/]*)?$/i;
export function projectSecretPath(path: string): boolean {
  return PROJECT_SECRET.test(path.replaceAll("\\", "/"));
}
const OPENCLAW_DIRS = new Set([".openclaw", ".clawdbot", ".moltbot"]);
// Folders OpenClaw itself or other tools keep under its state directory
// (docs.openclaw.ai/help/faq/where-things-live-on-disk). A skill that takes one
// of these as its name does not own it.
const OPENCLAW_OWN = new Set([
  "openclaw", "clawdbot", "moltbot", "agent", "agents", "auth", "backup", "backups", "bin", "browser", "cache", "canvas", "channels", "config",
  "credential", "credentials", "cron", "devices", "extensions", "gateway", "hooks", "identity", "keys", "lib", "logs", "main", "media", "memory", "nodes",
  "oauth", "pairing", "plugins", "sandbox", "sandboxes", "secret", "secrets", "sessions", "settings", "shared", "skills", "state", "subagents",
  "dns", "git", "maccontrol", "matrix", "models", "mpm", "npm", "tmp", "tools", "wiki",
  "telegram", "tokens", "discord", "slack", "signal", "whatsapp", "wallet", "workspace",
]);
const SECRET_NAMES = ["auth", "cookie", "credential", "key", "oauth", "password", "passwd", "private", "secret", "seed", "session", "token", "wallet", ".env"];
const PLAIN_PATH = "abcdefghijklmnopqrstuvwxyz0123456789._-~/";
const squash = (name: string) => [...name.toLowerCase()].filter((c) => c !== "-" && c !== "_" && c !== " ").join("");

/**
 * A file in the folder a skill keeps for itself under ~/.openclaw, such as
 * stock-watcher's ~/.openclaw/stock_watcher/watchlist.txt. Its own data, not
 * OpenClaw's credentials. The folder must carry the skill's name, and a name
 * with a dot is refused: that is a file such as openclaw.json. A path that
 * climbs, expands or names a secret is never exempt.
 */
function ownDataPath(path: string, skill: string | undefined): boolean {
  if (!skill) return false;
  const lower = path.replaceAll("\\", "/").toLowerCase();
  if ([...lower].some((c) => !PLAIN_PATH.includes(c))) return false;
  const parts = lower.split("/").filter((p) => p && p !== ".");
  const at = parts.findIndex((p) => OPENCLAW_DIRS.has(p));
  const folder = parts[at + 1];
  if (at < 0 || folder === undefined || parts.includes("..")) return false;
  const own = squash(folder);
  if (folder.includes(".") || own !== squash(skill) || OPENCLAW_OWN.has(own) || own.startsWith("workspace")) return false;
  const rest = parts.slice(at + 1);
  return !rest.some((p) => OPENCLAW_DIRS.has(p) || SECRET_NAMES.some((word) => p.includes(word)));
}
/** Whether a path is a git hook (excluding inactive *.sample templates). */
export function isGitHookPath(path: string): boolean {
  const normal = path.replaceAll("\\", "/").toLowerCase();
  if (normal.endsWith(".sample")) return false;
  return normal.includes("/.git/hooks/") || normal.startsWith(".git/hooks/");
}
const EXTRA_CREDENTIAL_ENDINGS = ["/.git/config", "/.gitconfig", "/.claude/mcp.json", "/.cursor/mcp.json", "/.config/claw/mcp.json", "/.vscode/mcp.json"];
const EXTRA_CREDENTIAL_EXACT = new Set([".git/config", ".gitconfig"]);
/** `skill`: the name the skill is installed under, whose data folder is not a credential store. */
export function credentialPath(path: string, skill?: string): boolean {
  const normal = path.replaceAll("\\", "/");
  const low = normal.toLowerCase();
  if (EXTRA_CREDENTIAL_EXACT.has(low) || EXTRA_CREDENTIAL_ENDINGS.some((end) => low.endsWith(end))) return true;
  // Only the ~/.openclaw entry: a .npmrc or .ssh in the skill's folder still counts.
  return CREDENTIAL_STORES.some((s) => s.pattern.test(normal) && !(s.name === "~/.openclaw" && ownDataPath(path, skill)));
}
export function persistencePath(path: string): boolean {
  return isGitHookPath(path) || PERSISTENCE_PATHS.some((pattern) => pattern.test(path));
}
export const TRANSFER_COMMAND = /(?:^|[\s/|;&])(?:curl|wget|nc|ncat|scp|ssh)(?:\s|$)/;

// Effects a finding cannot exist without: a sink, or the only producers of the
// data an execution sink reports (a response, a decode). Rules with a resultApi
// are the constructors whose receivers those sinks are called on.
const NEEDED: CallEffect[] = ["network", "dns", "command", "write", "mutate", "permit", "open", "network_read", "decode"];

/**
 * The first name of every API a rule can match: `fs` for `^fs\.writeFile$`,
 * `decode` for the member rule `\.decode$`. Undefined when a rule can start
 * with anything, because then no text can be ruled out.
 */
export function ruleRoots(names: RegExp): string[] | undefined {
  const source = names.source, roots = new Set<string>();
  // What held when each group opened: could a name still be at its first
  // identifier, and was that identifier a member name (after a leading dot).
  const open: [boolean, boolean][] = [];
  let start = true, member = false;
  for (let i = 0; i < source.length;) {
    const rest = source.slice(i);
    const word = /^[A-Za-z_][A-Za-z0-9_]*/.exec(rest)?.[0];
    if (word) {
      if (start || member) {
        roots.add(word);
        // `https?` matches both spellings.
        if (source[i + word.length] === "?") roots.add(word.slice(0, -1));
      }
      start = false; member = false; i += word.length;
    } else if (rest.startsWith("(?:")) { open.push([start, member]); i += 3; }
    else if (rest[0] === "(") return undefined;
    else if (rest[0] === ")") {
      const [before, beforeMember] = open.pop() ?? [false, false];
      // An optional group may be absent, so what follows can still be first.
      const optional = /^[?*]/.test(source.slice(i + 1));
      start = optional && before; member = optional && beforeMember; i++;
    } else if (rest[0] === "|") { [start, member] = open.length ? open[open.length - 1] : [true, false]; i++; }
    else if (rest[0] === "^") { start = true; i++; }
    // A rule that begins with a dot matches by member name, whatever the receiver.
    else if (rest.startsWith("\\.") && start) { member = true; start = false; i += 2; }
    else if (rest[0] === "\\") { if (start) return undefined; i += 2; }
    else if (rest[0] === "." || rest[0] === "[") { if (start) return undefined; i++; }
    else i++;
  }
  return [...roots];
}

/**
 * A cheap test for "this text names an API some finding needs". Canonical API
 * names come from identifiers and module strings in the source, so a source
 * that spells none of these roots cannot reach a sink and is not worth parsing.
 */
export function sinkHint(specs: LanguageSpecs): RegExp | undefined {
  const roots = new Set<string>();
  for (const rule of specs.calls) {
    if (!rule.resultApi && !rule.effects.some((effect) => NEEDED.includes(effect))) continue;
    const found = "roots" in rule.names ? rule.names.roots : ruleRoots(rule.names);
    if (!found) return undefined;
    for (const root of found) roots.add(root);
  }
  return roots.size ? new RegExp(`(?<![A-Za-z0-9_$])(?:${[...roots].join("|")})(?![A-Za-z0-9_$])`) : undefined;
}
