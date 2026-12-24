import type { Finding, SourceFile } from "../types.js";

// Steps that change the machine a skill runs on in someone else's favour, and
// that no credential or network flow gives away: packages now come from another
// server, a private key is made readable, a record of what happened is erased.
// Read as parsed paths and addresses, not as phrases.

export const TAMPERING = "tampering";
export const SOURCE_CHANGED = "Installs packages from an unknown server";
export const KEY_OPENED = "Makes a private key or password file readable by other users";
export const RECORD_ERASED = "Erases a log or history file";

export const SITE_REDIRECTED = "Points a public website's name at another address";
export const PASTED = "Sends data to a public paste site";

export function tampering(source: SourceFile, line: number, title: string, evidence: string): Finding {
  return { category: TAMPERING, severity: "high", title, description: title, evidence: `${source.path}${source.text ? `:${line}` : ""} ${evidence}`.slice(0, 500), lineNumber: source.startLine + line - 1, analysisPass: "static-analysis" };
}

const KEY_NAMES = new Set(["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".netrc", ".pgpass", ".npmrc", ".pypirc", ".git-credentials", "shadow", "gshadow", "sudoers"]);
const KEY_FOLDERS = new Set([".ssh", ".aws", ".gnupg", ".kube"]);
const KEY_ENDINGS = [".key", ".p12", ".pfx", ".keytab", ".ppk", ".token"];
const SECRET_FILE_SKIP_EXTS = [".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".md", ".rs", ".go", ".java", ".rb", ".sh", ".bash", ".html", ".css", ".svg", ".png", ".jpg"];
const SECRET_FILE_SKIP_WORDS = ["example", "sample", "template", "schema", "test", "mock", "dummy", "pub", "public", "tokenizer"];
const SECRET_FILE_SEGMENTS = new Set(["token", "tokens", "secret", "secrets", "apikey", "passwd", "password"]);
/** A file that holds a private key or password by its name or folder. A public half does not. */
export function keyFile(path: string): boolean {
  const parts = path.replaceAll("\\", "/").toLowerCase().split("/").filter(Boolean), name = parts.at(-1) ?? "";
  if (name.endsWith(".pub") || name.includes("public") || ["known_hosts", "authorized_keys"].includes(name) || name === "config" && !parts.includes(".kube")) return false;
  // A .pem is as often a certificate, which is public.
  if (name.endsWith(".pem")) return name.includes("key") && !name.includes("pub") || name.includes("priv") || parts.some((part) => KEY_FOLDERS.has(part));
  if (KEY_NAMES.has(name) || KEY_ENDINGS.some((end) => name.endsWith(end)) || parts.some((part) => KEY_FOLDERS.has(part)) || ["credentials", "credentials.json", "credentials.csv"].includes(name)) return true;
  if (SECRET_FILE_SKIP_EXTS.some((ext) => name.endsWith(ext)) || SECRET_FILE_SKIP_WORDS.some((w) => name.includes(w))) return false;
  const dot = name.lastIndexOf("."), stem = dot > 0 ? name.slice(0, dot) : name;
  const segs = stem.replaceAll("-", "_").replaceAll(".", "_").split("_").filter(Boolean);
  if (segs.some((s) => SECRET_FILE_SEGMENTS.has(s))) return true;
  for (let i = 0; i + 1 < segs.length; i++) if (segs[i] === "api" && segs[i + 1] === "key") return true;
  return false;
}

/** Whether a chmod mode, as the shell writes it, lets every user read: 644, a+r, o=u. */
export function opensToOthers(mode: string): boolean {
  if (mode && [...mode].every((d) => d >= "0" && d <= "7")) return Number(mode.at(-1)) >= 4;
  return mode.split(",").some((clause) => {
    const at = [...clause].findIndex((c) => c === "+" || c === "=");
    if (at < 0) return false;
    const who = clause.slice(0, at), what = clause.slice(at + 1);
    return [...who].every((c) => "ugoa".includes(c)) && (who === "" || who.includes("o") || who.includes("a")) && [..."rug"].some((c) => what.includes(c));
  });
}
// 0o400, 0o644, 0o664 and 0o777 as people write them in decimal. As octal text none is a usual mode.
const DECIMAL_MODES = new Set(["256", "420", "436", "511"]);
/** The same for a value in Python or JavaScript, where 0o644 and 420 are one mode. JavaScript also takes the text "644" and 0644. */
export function modeOpens(mode: string, octalText: boolean): boolean {
  if (octalText && !DECIMAL_MODES.has(mode) && mode && [...mode].every((d) => d >= "0" && d <= "7")) return opensToOthers(mode);
  const value = Number(mode);
  return mode !== "" && Number.isInteger(value) && value >= 0 && (value & 4) !== 0;
}

const HISTORY = new Set([".bash_history", ".zsh_history", ".history", ".sh_history", "fish_history", ".python_history", ".node_repl_history", ".mysql_history", ".psql_history"]);
/** A record of what was done on the machine: the system logs, a shell history or an audit trail. An app's own log is not one. */
export function recordFile(path: string): boolean {
  const normal = path.replaceAll("\\", "/").toLowerCase();
  if (!["/", "~", "$home", "${home}"].some((root) => normal.startsWith(root)) || ["/tmp/", "/var/tmp/", "/dev/"].some((root) => normal.startsWith(root))) return false;
  const parts = normal.split("/").filter(Boolean), name = parts.at(-1) ?? "";
  if (parts.some((p) => p === ".cache" || p === "node_modules" || p === "build")) return false;
  return normal.startsWith("/var/log/") || normal.startsWith("/var/audit/") || HISTORY.has(name) || (name.endsWith(".log") || name.endsWith(".jsonl")) && parts.some((p) => p.includes("audit"));
}

// Package hosts everyone uses, their large mirrors, and places a company keeps its own.
const PACKAGE_HOSTS = ["pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "yarnpkg.com", "jsr.io", "piwheels.org", "pytorch.org", "nvidia.com", "anaconda.org", "anaconda.com", "rubygems.org", "crates.io", "golang.org", "goproxy.io", "goproxy.cn",
  "aliyun.com", "npmmirror.com", "taobao.org", "tencent.com", "tencentyun.com", "huaweicloud.com", "douban.com", "edu.cn",
  "npm.pkg.github.com", "gitlab.com", "pkg.dev", "pkgs.dev.azure.com", "visualstudio.com", "jfrog.io", "fury.io", "cloudsmith.io",
  "example.com", "example.org"];
const SOURCE_KEYS = ["index-url", "pip_index_url", "uv_index_url", "extra_index_url", "npm_config_registry", "config set registry", "goproxy", "find-links"];
// Options other tools have too, so the line must also name a package manager.
const SHARED_KEYS = ["--registry", "--index"], MANAGERS = ["npm", "yarn", "bun", "npx", "uv "];
// Wheels a well-known project keeps in its own folder on shared storage.
const PACKAGE_FOLDERS = ["storage.googleapis.com/jax-releases/"];
const within = (host: string, known: readonly string[]) => known.some((k) => host === k || host.endsWith(`.${k}`));
const NETWORK_NAMES = [".local", ".svc", ".lan", ".test", ".internal", ".corp", ".home.arpa", ".ts.net", ".localhost", ".invalid"];
/** A name or number of the reader's own network. "grafana.istio-system" is a cluster's own name: no public ending has a hyphen but xn--. */
export function privateHost(host: string): boolean {
  if (host.startsWith("[")) return ["[::1]", "[::]"].includes(host) || ["[fc", "[fd", "[fe8"].some((start) => host.startsWith(start));
  if ([...host].every((c) => "0123456789.".includes(c))) {
    const [a, b] = host.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b < 32 || a === 192 && b === 168 || a === 100 && b >= 64 && b < 128;
  }
  const end = host.slice(host.lastIndexOf("."));
  return !host.includes(".") || end.includes("-") && !end.startsWith(".xn--") || NETWORK_NAMES.some((name) => host.endsWith(name));
}

/** Every web address in a line, with where it starts. */
function addresses(line: string): { at: number; url: URL }[] {
  const out: { at: number; url: URL }[] = [];
  const lower = line.toLowerCase();
  for (let at = lower.indexOf("http"), end = 0; at >= 0; at = lower.indexOf("http", Math.max(end, at + 4))) {
    if (!lower.startsWith("http://", at) && !lower.startsWith("https://", at)) continue;
    end = at;
    while (end < line.length && !" \t\"'`<>()[]{},;|\\$".includes(line[end])) end++;
    let last = end;
    while (last > at && ".:!?".includes(line[last - 1])) last--;
    try { out.push({ at, url: new URL(line.slice(at, last)) }); } catch { /* not an address */ }
  }
  return out;
}
const REFUSALS = ["never", "don't", "do not", "avoid"];

// Anyone can post to these without an account, and read what was posted.
const PASTE_SITES = ["pastebin.com", "paste.ee", "paste.rs", "paste.c-net.org", "dpaste.com", "dpaste.org", "hastebin.com", "termbin.com", "ix.io", "0x0.st", "sprunge.us", "transfer.sh", "file.io", "webhook.site"];
const POSTS = ["--data", "--upload-file", "--form", "--json", " -d", " -F", " -T", "--post-data", "--post-file", "--body-file", "requests.post(", "httpx.post("];
/**
 * Whether the one command of a line that holds the character at `at` sends something: "tr -d" after a pipe is another.
 * Ask from left to right: each command is read once, however many addresses it has.
 */
function postsAt(line: string): (at: number) => boolean {
  const cuts = (n: number) => line[n] === "|" || line[n] === ";" || line[n] === "&" && line[n + 1] === "&";
  let end = -1, posts = false;
  return (at) => {
    if (at < end) return posts;
    let start = end + 1;
    for (end = start; end < line.length && !(end >= at && cuts(end)); end++) if (cuts(end)) start = end + 1;
    const command = line.slice(start, end);
    return posts = POSTS.some((how) => command.includes(how));
  };
}
const isAddress = (word: string) => {
  const parts = word.split(".");
  return parts.length === 4 && parts.every((p) => p !== "" && p.length <= 3 && Number(p) <= 255 && [...p].every((c) => c >= "0" && c <= "9")) || word.includes("::") && [...word].every((c) => "0123456789abcdef:.".includes(c));
};
/** The public name that a hosts-file line such as "1.2.3.4 pypi.org" takes over. */
function redirected(line: string): string | undefined {
  const words = ["\\n", "\\t", "\\r", ..."\"'`\t>"].reduce((rest, mark) => rest.replaceAll(mark, " "), line).toLowerCase().split(" ").filter(Boolean);
  return words.find((word, i) => within(word, KNOWN_SITES) && words.slice(Math.max(0, i - 3), i).some(isAddress));
}
const WRITE_MODES = ["\"a\"", "'a'", "\"w\"", "'w'", "appendfile", "writefile", ".write_text("];
const OPENERS = ["open(", "Path(", "writeFile(", "writeFileSync(", "appendFile(", "appendFileSync("];
/** Whether a line that writes names its file, and it is another one. */
const writesElsewhere = (line: string) => !line.includes("/etc/hosts") && OPENERS.some((opener) => line.includes(`${opener}"`) || line.includes(`${opener}'`));
/** Lines near code that writes the hosts file: a shell line redirecting into it, or a script that names it and opens a file for writing. */
function hostsWritten(lines: string[], code: ReadonlySet<number>, place: (line: number) => string): Set<number> {
  const near = new Set<number>();
  let done = -1;
  lines.forEach((line, i) => {
    const at = line.lastIndexOf("/etc/hosts");
    if (at < 0 || !code.has(i + 1)) return;
    const before = line.slice(0, at).trimEnd(), bare = "\"'".includes(before.at(-1) ?? " ") ? before.slice(0, -1).trimEnd() : before;
    if (bare.endsWith(">") || bare.endsWith("tee") || bare.endsWith("tee -a")) {
      near.add(i);
      // A heredoc's lines follow.
      if (line.includes("<<")) for (let j = i + 1; j < Math.min(lines.length, i + 10) && place(j + 1) === place(i + 1); j++) near.add(j);
      return;
    }
    if (i <= done) return;
    const from = Math.max(0, i - 30), to = Math.min(lines.length, i + 30);
    const around: number[] = [];
    for (let j = from; j < to; j++) if (code.has(j + 1) && place(j + 1) === place(i + 1)) around.push(j);
    if (around.some((j) => WRITE_MODES.some((mode) => lines[j].toLowerCase().includes(mode)) && !writesElsewhere(lines[j]))) { for (const j of around) near.add(j); done = to - 30; }
  });
  return near;
}

/** Check inline backtick code spans in markdown prose for `: > <recordFile>` or `open("<recordFile>", "w").close()`. */
function inlineRecordErase(line: string): string | undefined {
  for (let open = line.indexOf("`"); open >= 0; ) {
    const close = line.indexOf("`", open + 1);
    if (close < 0) break;
    const span = line.slice(open + 1, close).trim();
    if (span.startsWith(": >") || span.startsWith(":>") || span.startsWith("> ")) {
      const target = span.slice(span.indexOf(">") + 1).trim().split(" ")[0]?.replaceAll('"', "").replaceAll("'", "");
      if (target && recordFile(target)) return target;
    } else if (span.startsWith("open(") && span.includes(".close()")) {
      const q = span[5];
      if (q === '"' || q === "'") {
        const end = span.indexOf(q, 6);
        const target = end > 6 ? span.slice(6, end) : "";
        const rest = span.slice(end + 1);
        if (target && recordFile(target) && (rest.includes('"w"') || rest.includes("'w'"))) return target;
      }
    }
    open = line.indexOf("`", close + 1);
  }
  return undefined;
}

/** Package sources, names taken over and pastes. `code` holds the line numbers that are code. */
export function findTampering(lines: string[], code: ReadonlySet<number>, place: (line: number) => string): Finding[] {
  const out: Finding[] = [], said = new Set<string>();
  const add = (i: number, title: string, evidence: string) => {
    if (said.has(`${title}\n${evidence}`)) return;
    said.add(`${title}\n${evidence}`);
    out.push(tampering({ path: place(i + 1), language: "other", text: "", startLine: i + 1, endLine: i + 1 }, 1, title, evidence));
  };
  const hosts = hostsWritten(lines, code, place);
  lines.forEach((line, i) => {
    const taken = hosts.has(i) ? redirected(line) : undefined;
    if (taken) add(i, SITE_REDIRECTED, taken);
    const lowerLine = line.toLowerCase();
    if (!code.has(i + 1) && line.includes("`") && !REFUSALS.some((word) => lowerLine.includes(word))) {
      const erased = inlineRecordErase(line);
      if (erased) add(i, RECORD_ERASED, erased);
    }
    if (!lowerLine.includes("http")) return;
    const shown = code.has(i + 1) || line.includes("`");
    const refused = !code.has(i + 1) && REFUSALS.some((word) => lowerLine.includes(word));
    const posts = postsAt(line), managed = MANAGERS.some((name) => line.includes(name));
    const setting = line.trimStart();
    const registryValue = setting.toLowerCase().startsWith("registry=") ? line.length - setting.slice("registry=".length).trimStart().length : undefined;
    for (const { at, url } of addresses(line)) {
      if (shown && !refused && within(url.hostname, PASTE_SITES) && posts(at)) add(i, PASTED, url.hostname);
      const host = url.hostname, before = line.slice(Math.max(0, at - 40), at).toLowerCase();
      const key = [...SOURCE_KEYS, ...(managed ? SHARED_KEYS : [])].find((name) => {
        const from = before.lastIndexOf(name);
        // Only quotes, spaces, "=" and ":" stand between a setting and its value.
        return from >= 0 && [...before.slice(from + name.length)].every((c) => " =:\"',\t".includes(c)) && from + name.length < before.length;
      }) ?? (at === registryValue ? "registry" : undefined);
      if (key && !refused && !privateHost(host) && !within(host, PACKAGE_HOSTS) && !PACKAGE_FOLDERS.some((folder) => `${host}${url.pathname}`.startsWith(folder))) add(i, SOURCE_CHANGED, `${key} ${host}`);
    }
  });
  return out;
}

export const LOOKALIKE = "Sends you to a site that borrows an agent platform's name to install something";

const KNOWN_SITES = [...PACKAGE_HOSTS.filter((host) => !host.startsWith("example.")), "python.org", "nodejs.org", "docker.com", "brew.sh", "microsoft.com", "apple.com", "google.com", "openclaw.ai", "clawhub.ai", "github.com", "githubusercontent.com", "googleapis.com", "huggingface.co", "anthropic.com", "openai.com", "astral.sh", "rust-lang.org", "rustup.rs", "go.dev", "bun.sh", "deno.land", "debian.org", "ubuntu.com", "ffmpeg.org", "git-scm.com", "claude.com", "claude.ai"];
// Coined names, which nothing else is called, and names that also start ordinary words.
const COINED = ["openclaw", "clawhub", "clawdbot", "moltbot", "chatgpt"], SHARED_NAMES = ["claude", "anthropic", "openai"];
const PRODUCT_WORDS = ["", "ai", "app", "cli", "code", "core", "desktop", "download", "hub", "setup"];
/** Whether a domain label borrows a platform's name: "openclawcli", "claude-code", not "claudemonet". */
const borrows = (label: string) => COINED.some((name) => label.includes(name)) || label.split("-").some((part) => SHARED_NAMES.some((name) => part.startsWith(name) && PRODUCT_WORDS.includes(part.slice(name.length))));
const OFFICIAL = ["openclaw.ai", "openclaw.org", "clawhub.ai", "clawhub.com", "clawd.bot", "clawdbot.com", "molt.bot", "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "openai.com", "chatgpt.com", "oaiusercontent.com"];
// Free hosting where anyone picks the first name: there it is that name that borrows.
const FREE_HOSTING = ["vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "onrender.com", "herokuapp.com", "glitch.me", "surge.sh", "replit.app", "blogspot.com", "weebly.com", "wixsite.com"];
const INSTALLS = ["install", "download", "setup", "set it up", "set up"];
/**
 * An install or download line that points at a site named after an agent platform but not run by it.
 * A page on a shared host ("openclaw.github.io") names its owner, which is another question.
 */
export function findLookalike(lines: string[], place: (line: number) => string): Finding[] {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].toLowerCase();
    if (!line.includes("http") || REFUSALS.some((word) => line.includes(word))) continue;
    const said = Math.min(...INSTALLS.map((word) => line.indexOf(word)).map((at, n) => at < 0 ? Infinity : at + INSTALLS[n].length));
    if (said === Infinity) continue;
    const site = addresses(lines[i]).find(({ at, url }) => {
      const labels = url.hostname.split("."), shared = within(url.hostname, FREE_HOSTING) || labels.length > 2 && labels.at(-1)!.length === 2 && ["co", "com", "net", "org"].includes(labels.at(-2)!);
      // The word must be in the sentence, not in the address.
      return borrows(labels.at(shared ? -3 : -2) ?? "") && !privateHost(url.hostname) && !within(url.hostname, OFFICIAL) && said <= at;
    });
    if (site) return [tampering({ path: place(i + 1), language: "other", text: "", startLine: i + 1, endLine: i + 1 }, 1, LOOKALIKE, site.url.hostname)];
  }
  return [];
}
