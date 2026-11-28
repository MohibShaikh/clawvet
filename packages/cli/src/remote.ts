// `scan --remote`: download a skill's whole bundle and extract it into a
// private temp dir, so the normal local assembly path can inspect it.
//
// The archive is untrusted. Every entry is checked against the limits and path
// rules below before a single byte is written, and nothing in it is executed.
// ZIP is the only format: ClawHub serves skill bundles as zip, and GitHub's
// codeload serves any commit as zip. Parsing uses Node built-ins only (zlib
// raw inflate with an output cap), so no archive library enters the supply chain.
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { inflateRawSync } from "node:zlib";

export const REMOTE_LIMITS = {
  /** Bytes read from the network for one archive. */
  downloadBytes: 32 * 1024 * 1024,
  /** Bytes read for a JSON API reply. */
  jsonBytes: 256 * 1024,
  /** Central directory records parsed (the whole archive, extracted or not). */
  archiveEntries: 20_000,
  /** Entries written to disk, files and directories together. */
  entries: 1024,
  /** Uncompressed bytes written, all files together. */
  totalBytes: 32 * 1024 * 1024,
  /** Uncompressed bytes of one file. */
  fileBytes: 8 * 1024 * 1024,
  /** Uncompressed / compressed, checked for files above ratioFloorBytes. */
  ratio: 200,
  ratioFloorBytes: 64 * 1024,
  /** One API request, headers and body. */
  requestMs: 30_000,
  /** The archive download, headers and body. */
  downloadMs: 120_000,
} as const;

export type RemoteLimits = { [K in keyof typeof REMOTE_LIMITS]: number };

/** A fetch, archive or limit problem. The scan did not run (exit 2). */
export class RemoteError extends Error {}

export type RemoteTarget =
  | { kind: "clawhub"; slug: string; owner?: string }
  | { kind: "github"; owner: string; repo: string; ref: string; path: string };

const SLUG = /^[a-z0-9][a-z0-9_-]{0,63}$/i;
const GH_NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const GH_REF = /^[A-Za-z0-9_.\-/]{1,200}$/;
const CLAWHUB = "https://clawhub.ai";
const CODELOAD = "https://codeload.github.com";

export function parseRemoteTarget(input: string): RemoteTarget {
  const target = input.trim();
  if (/^https?:\/\//i.test(target)) {
    let url: URL;
    try { url = new URL(target); } catch { throw new RemoteError(`Invalid URL "${target}".`); }
    if (url.protocol !== "https:" || url.hostname.toLowerCase() !== "github.com") {
      throw new RemoteError("--remote accepts a ClawHub skill name or an https://github.com/<owner>/<repo> URL.");
    }
    const parts = url.pathname.split("/").filter(Boolean).map((p) => decodeURIComponent(p));
    const [owner, rawRepo, mode, ref, ...rest] = parts;
    const repo = rawRepo?.replace(/\.git$/, "");
    if (!owner || !repo || !GH_NAME.test(owner) || !GH_NAME.test(repo) || (mode && !ref)) {
      throw new RemoteError(`Unsupported GitHub URL "${target}". Use https://github.com/<owner>/<repo>[/tree/<ref>/<path>].`);
    }
    if (mode && mode !== "tree" && mode !== "blob") throw new RemoteError(`Unsupported GitHub URL "${target}".`);
    // A blob URL names a file; the skill is the folder holding it.
    const path = (mode === "blob" ? rest.slice(0, -1) : rest).join("/");
    const gitRef = ref ?? "HEAD";
    if (!GH_REF.test(gitRef) || gitRef.split("/").includes("..")) throw new RemoteError(`Invalid git ref "${gitRef}".`);
    if (path && !safeRelative(path)) throw new RemoteError(`Invalid path "${path}" in GitHub URL.`);
    return { kind: "github", owner, repo, ref: gitRef, path };
  }
  const m = /^@?([^/]+)\/([^/]+)$/.exec(target);
  const [owner, slug] = m ? [m[1], m[2]] : [undefined, target];
  if (!SLUG.test(slug) || (owner !== undefined && !SLUG.test(owner))) {
    throw new RemoteError(`Invalid skill name "${target}". Must be 1-64 chars, alphanumeric + dash/underscore, optionally as owner/name.`);
  }
  return { kind: "clawhub", slug, ...(owner ? { owner } : {}) };
}

function safeRelative(path: string): boolean {
  const parts = path.split("/");
  return parts.every((p) => p !== "" && p !== "." && p !== ".." && !p.includes("\\") && !p.includes("\0"));
}

interface FetchOptions { fetchImpl: typeof fetch; limits: RemoteLimits }

async function readBounded(res: Response, max: number, what: string): Promise<Buffer> {
  const declared = Number(res.headers.get("content-length") ?? NaN);
  if (Number.isFinite(declared) && declared > max) {
    await res.body?.cancel().catch(() => {});
    throw new RemoteError(`${what} is ${declared} bytes, over the ${max}-byte download limit.`);
  }
  const reader = res.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > max) {
        await reader.cancel().catch(() => {});
        throw new RemoteError(`${what} exceeds the ${max}-byte download limit.`);
      }
      chunks.push(chunk.value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks);
}

async function get(url: string, opts: FetchOptions, timeoutMs = opts.limits.requestMs): Promise<Response> {
  let res: Response;
  try {
    res = await opts.fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs), redirect: "follow" });
  } catch (err) {
    const timeout = err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
    throw new RemoteError(timeout ? `Timed out fetching ${url}.` : `Could not reach ${new URL(url).host}: ${err instanceof Error ? err.message : String(err)}`);
  }
  // A redirect may not downgrade to plain http.
  if (res.url && !res.url.startsWith("https://")) {
    await res.body?.cancel().catch(() => {});
    throw new RemoteError(`Refusing a redirect to a non-https URL from ${url}.`);
  }
  return res;
}

async function getArchive(url: string, opts: FetchOptions, what: string): Promise<Buffer> {
  const res = await get(url, opts, opts.limits.downloadMs);
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new RemoteError(`${what}: HTTP ${res.status} from ${new URL(url).host}.`);
  }
  // Timeouts cover the body too: the request signal is still live while it streams.
  try { return await readBounded(res, opts.limits.downloadBytes, what); }
  catch (err) {
    if (err instanceof RemoteError) throw err;
    if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
      throw new RemoteError(`${what}: timed out after ${Math.round(opts.limits.downloadMs / 1000)} s.`);
    }
    throw new RemoteError(`${what}: download interrupted (${err instanceof Error ? err.message : String(err)}).`);
  }
}

interface ArchivePlan { url: string; what: string; strip: boolean; path: string; skipRootMeta: boolean }

/** Ask ClawHub where the bundle lives, as `openclaw skills install` does. */
async function planClawHub(target: Extract<RemoteTarget, { kind: "clawhub" }>, opts: FetchOptions): Promise<ArchivePlan> {
  const query = new URLSearchParams({ slug: target.slug, ...(target.owner ? { ownerHandle: target.owner } : {}) });
  const fallback: ArchivePlan = { url: `${CLAWHUB}/api/v1/download?${query}`, what: `ClawHub bundle for "${target.slug}"`, strip: false, path: "", skipRootMeta: true };
  const install = new URL(`${CLAWHUB}/api/v1/skills/${encodeURIComponent(target.slug)}/install`);
  if (target.owner) install.searchParams.set("ownerHandle", target.owner);
  const res = await get(install.toString(), opts);
  if (res.status === 404) {
    await res.body?.cancel().catch(() => {});
    throw new RemoteError(`Skill "${target.owner ? `${target.owner}/` : ""}${target.slug}" was not found on ClawHub.`);
  }
  let body: Record<string, unknown> | undefined;
  if (res.ok || [403, 409, 410].includes(res.status)) {
    try { body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBounded(res, opts.limits.jsonBytes, "ClawHub install reply"))); }
    catch (err) { if (err instanceof RemoteError) throw err; body = undefined; }
  } else {
    await res.body?.cancel().catch(() => {});
  }
  if (!body || typeof body !== "object") return fallback;
  if (body.ok === false) {
    const message = typeof body.message === "string" ? body.message.slice(0, 300) : "ClawHub says it is not installable";
    throw new RemoteError(`Skill "${target.slug}": ${message}`);
  }
  const archive = body.archive as { downloadUrl?: unknown } | undefined;
  const github = body.github as { repo?: unknown; commit?: unknown; path?: unknown } | undefined;
  if (body.installKind === "github" && github) {
    const repo = typeof github.repo === "string" ? github.repo : "";
    const commit = typeof github.commit === "string" ? github.commit.toLowerCase() : "";
    const path = typeof github.path === "string" ? github.path.replace(/^\/+|\/+$/g, "") : "";
    const [owner, name, extra] = repo.split("/");
    if (!owner || !name || extra !== undefined || !GH_NAME.test(owner) || !GH_NAME.test(name) || !/^[0-9a-f]{40}$/.test(commit) || (path && !safeRelative(path))) {
      throw new RemoteError(`ClawHub resolved "${target.slug}" to a GitHub source ClawVet cannot pin (needs owner/repo and a 40-character commit).`);
    }
    return { url: `${CODELOAD}/${owner}/${name}/zip/${commit}`, what: `GitHub source for "${target.slug}" (${repo}@${commit.slice(0, 12)})`, strip: true, path, skipRootMeta: false };
  }
  if (body.installKind === "archive" && typeof archive?.downloadUrl === "string") {
    let url: URL;
    try { url = new URL(archive.downloadUrl, `${CLAWHUB}/`); } catch { return fallback; }
    if (url.origin !== CLAWHUB) throw new RemoteError(`ClawHub pointed the "${target.slug}" download at ${url.origin}, which ClawVet does not fetch from.`);
    return { ...fallback, url: url.toString() };
  }
  return fallback;
}

// ---- ZIP reading ----------------------------------------------------------

interface ZipEntry {
  name: string; method: number; crc: number; compressed: number; size: number; offset: number;
  kind: "file" | "dir" | "link" | "special"; encrypted: boolean;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const S_IFMT = 0o170000, S_IFREG = 0o100000, S_IFDIR = 0o040000, S_IFLNK = 0o120000;

function readCentralDirectory(zip: Buffer, limits: RemoteLimits): ZipEntry[] {
  const bad = (why: string): never => { throw new RemoteError(`Malformed archive: ${why}.`); };
  if (zip.length < 22) bad("too short");
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) bad("no end of central directory");
  const disk = zip.readUInt16LE(eocd + 4), cdDisk = zip.readUInt16LE(eocd + 6);
  const count = zip.readUInt16LE(eocd + 10), cdSize = zip.readUInt32LE(eocd + 12), cdOffset = zip.readUInt32LE(eocd + 16);
  if (disk !== 0 || cdDisk !== 0 || zip.readUInt16LE(eocd + 8) !== count) bad("multi-disk archives are not supported");
  if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) bad("ZIP64 archives are not supported");
  if (count > limits.archiveEntries) throw new RemoteError(`Archive has ${count} entries, over the ${limits.archiveEntries}-entry limit.`);
  if (cdOffset + cdSize > eocd) bad("central directory out of range");
  const entries: ZipEntry[] = [];
  let p = cdOffset;
  for (let i = 0; i < count; i++) {
    if (p + 46 > cdOffset + cdSize || zip.readUInt32LE(p) !== 0x02014b50) bad("bad central directory record");
    const madeBy = zip.readUInt16LE(p + 4), flags = zip.readUInt16LE(p + 8), method = zip.readUInt16LE(p + 10);
    const crc = zip.readUInt32LE(p + 16), compressed = zip.readUInt32LE(p + 20), size = zip.readUInt32LE(p + 24);
    const nameLen = zip.readUInt16LE(p + 28), extraLen = zip.readUInt16LE(p + 30), commentLen = zip.readUInt16LE(p + 32);
    const external = zip.readUInt32LE(p + 38), offset = zip.readUInt32LE(p + 42);
    const end = p + 46 + nameLen + extraLen + commentLen;
    if (end > cdOffset + cdSize) bad("central directory record out of range");
    let name: string;
    try { name = new TextDecoder("utf-8", { fatal: true }).decode(zip.subarray(p + 46, p + 46 + nameLen)); }
    catch { name = bad("entry name is not UTF-8"); }
    if (compressed === 0xffffffff || size === 0xffffffff || offset === 0xffffffff) bad("ZIP64 entries are not supported");
    // Unix mode lives in the high 16 bits when the archive was made on Unix.
    // Link and device checks run on the entries selected for extraction, so a
    // symlink elsewhere in a monorepo does not stop a scan of one skill in it.
    const type = (madeBy >> 8 === 3 ? external >>> 16 : 0) & S_IFMT;
    const slash = name.endsWith("/") || (external & 0x10) !== 0;
    let kind: ZipEntry["kind"];
    if (type === S_IFLNK) kind = "link";
    else if (type === S_IFDIR) kind = "dir";
    else if (type === S_IFREG) kind = slash ? bad(`"${name}" is both a file and a directory`) : "file";
    else if (type === 0) kind = slash ? "dir" : "file";
    else kind = "special";
    entries.push({ name, method, crc, compressed, size, offset, kind, encrypted: (flags & 0x1) !== 0 });
    p = end;
  }
  return entries;
}

function entryData(zip: Buffer, entry: ZipEntry, limits: RemoteLimits): Buffer {
  const bad = (why: string): never => { throw new RemoteError(`Malformed archive entry "${entry.name}": ${why}.`); };
  const p = entry.offset;
  if (p + 30 > zip.length || zip.readUInt32LE(p) !== 0x04034b50) bad("bad local header");
  const nameLen = zip.readUInt16LE(p + 26), extraLen = zip.readUInt16LE(p + 28);
  // The local name must match the central one, or two readers could see two different archives.
  if (zip.subarray(p + 30, p + 30 + nameLen).toString("utf8") !== entry.name) bad("local and central names differ");
  const start = p + 30 + nameLen + extraLen;
  if (start + entry.compressed > zip.length) bad("data out of range");
  const raw = zip.subarray(start, start + entry.compressed);
  let data: Buffer;
  if (entry.method === 0) {
    if (entry.compressed !== entry.size) bad("stored size mismatch");
    data = Buffer.from(raw);
  } else {
    // The cap stops a bomb that lies about its size before it fills memory.
    try { data = inflateRawSync(raw, { maxOutputLength: Math.max(1, Math.min(entry.size, limits.fileBytes)) + 1 }); }
    catch { data = bad("does not inflate within its declared size"); }
  }
  if (data.length !== entry.size) bad("size differs from the central directory");
  if (crc32(data) !== entry.crc) bad("CRC mismatch");
  return data;
}

interface Planned { rel: string; entry: ZipEntry }

/**
 * Check every entry, then write the selected ones under `dest`. Nothing is
 * written until all checks pass. Returns the number of files written.
 */
export function extractZip(zip: Buffer, dest: string, options: { strip?: boolean; path?: string; skipRootMeta?: boolean; limits?: RemoteLimits } = {}): number {
  const limits = options.limits ?? REMOTE_LIMITS;
  const entries = readCentralDirectory(zip, limits);
  const prefix = options.path ? `${options.path}/` : "";
  let top: string | undefined;
  const planned: Planned[] = [];
  // Case-folded path -> whether it is a directory, so "A.md" and "a.md" collide
  // as they would on a case-insensitive filesystem.
  const seen = new Map<string, boolean>();
  const dirs: string[] = [];
  let total = 0;
  const root = resolve(dest);
  for (const entry of entries) {
    let name = entry.name;
    if (name.startsWith("/") || name.startsWith("\\") || /^[A-Za-z]:/.test(name)) throw new RemoteError(`Archive entry "${name}" has an absolute path.`);
    if (name.includes("\\") || name.includes("\0") || /[\x00-\x1f]/.test(name)) throw new RemoteError(`Archive entry "${name}" has a backslash or control character in its path.`);
    name = name.replace(/\/+$/, "");
    if (!name) continue;
    if (!safeRelative(name)) throw new RemoteError(`Archive entry "${entry.name}" has an unsafe path ("..", "." or an empty segment).`);
    if (options.strip) {
      // GitHub wraps the tree in one <repo>-<ref>/ folder.
      const [head, ...rest] = name.split("/");
      if (top === undefined) top = head;
      else if (head !== top) throw new RemoteError("Malformed GitHub archive: more than one top-level folder.");
      name = rest.join("/");
      if (!name) continue;
    }
    if (prefix) {
      if (!name.startsWith(prefix)) continue;
      name = name.slice(prefix.length);
    }
    if (options.skipRootMeta && name === "_meta.json") continue; // ClawHub's listing metadata, not the publisher's
    if (entry.kind === "link") throw new RemoteError(`Archive entry "${entry.name}" is a symlink; ClawVet refuses links in a bundle.`);
    if (entry.kind === "special") throw new RemoteError(`Archive entry "${entry.name}" is a device, FIFO or socket.`);
    if (entry.encrypted) throw new RemoteError(`Archive entry "${entry.name}" is encrypted.`);
    const dir = entry.kind === "dir";
    if (!dir && entry.method !== 0 && entry.method !== 8) throw new RemoteError(`Archive entry "${entry.name}" uses unsupported compression method ${entry.method}.`);
    // Zip-slip after normalisation: the joined path must stay inside dest.
    const target = resolve(root, ...name.split("/"));
    if (!target.startsWith(root + sep)) throw new RemoteError(`Archive entry "${entry.name}" escapes the extraction folder.`);
    const key = name.toLowerCase();
    if (seen.has(key)) {
      if (seen.get(key) && dir) continue; // a directory listed twice is harmless
      throw new RemoteError(`Archive has duplicate entry "${name}".`);
    }
    // Every parent must be a directory, never a file written earlier or later.
    const segments = name.split("/");
    for (let i = 1; i < segments.length; i++) {
      const parent = segments.slice(0, i).join("/");
      const parentKey = parent.toLowerCase();
      if (seen.get(parentKey) === false) throw new RemoteError(`Archive entry "${name}" sits under a file of the same name.`);
      if (!seen.has(parentKey)) { seen.set(parentKey, true); dirs.push(parent); }
    }
    seen.set(key, dir);
    if (dir) dirs.push(name);
    if (seen.size > limits.entries) throw new RemoteError(`Archive has more than ${limits.entries} entries to extract.`);
    if (dir) continue;
    if (entry.size > limits.fileBytes) throw new RemoteError(`Archive entry "${name}" is ${entry.size} bytes, over the ${limits.fileBytes}-byte per-file limit.`);
    if (entry.size > limits.ratioFloorBytes && entry.size > entry.compressed * limits.ratio) {
      throw new RemoteError(`Archive entry "${name}" expands ${Math.round(entry.size / Math.max(1, entry.compressed))}x, over the ${limits.ratio}x compression-ratio limit.`);
    }
    total += entry.size;
    if (total > limits.totalBytes) throw new RemoteError(`Archive expands past the ${limits.totalBytes}-byte total limit.`);
    planned.push({ rel: name, entry });
  }
  // Inflate everything before writing, so a bad entry leaves nothing behind.
  const data = planned.map((p) => entryData(zip, p.entry, limits));
  for (const d of dirs) mkdirSync(join(root, ...d.split("/")), { recursive: true, mode: 0o700 });
  planned.forEach((p, i) => writeFileSync(join(root, ...p.rel.split("/")), data[i], { flag: "wx", mode: 0o600 }));
  return planned.length;
}

// ---- Public entry ---------------------------------------------------------

export interface RemoteBundle {
  /** The skill folder inside the private temp dir. */
  root: string;
  /** Name for reports and ban lists: the slug or the repo/folder name. */
  name: string;
  source: "clawhub" | "url";
  files: number;
  cleanup(): void;
}

export async function fetchRemoteBundle(input: string, options: { fetchImpl?: typeof fetch; limits?: Partial<RemoteLimits>; log?: (line: string) => void } = {}): Promise<RemoteBundle> {
  const target = parseRemoteTarget(input);
  const opts: FetchOptions = { fetchImpl: options.fetchImpl ?? fetch, limits: { ...REMOTE_LIMITS, ...options.limits } };
  const plan: ArchivePlan = target.kind === "clawhub"
    ? await planClawHub(target, opts)
    : { url: `${CODELOAD}/${target.owner}/${target.repo}/zip/${target.ref.split("/").map(encodeURIComponent).join("/")}`, what: `GitHub archive for ${target.owner}/${target.repo}@${target.ref}`, strip: true, path: target.path, skipRootMeta: false };
  options.log?.(`Downloading ${plan.what}...\n`);
  const zip = await getArchive(plan.url, opts, plan.what);
  const dir = mkdtempSync(join(tmpdir(), "clawvet-remote-"));
  const cleanup = () => rmSync(dir, { recursive: true, force: true });
  try {
    chmodSync(dir, 0o700);
    const root = join(dir, "skill");
    mkdirSync(root, { mode: 0o700 });
    const files = extractZip(zip, root, { strip: plan.strip, path: plan.path, skipRootMeta: plan.skipRootMeta, limits: opts.limits });
    if (files === 0) throw new RemoteError(`${plan.what} has no files${plan.path ? ` under ${plan.path}/` : ""}.`);
    const name = target.kind === "clawhub" ? target.slug : (target.path.split("/").pop() || target.repo);
    return { root, name, source: target.kind === "clawhub" ? "clawhub" : "url", files, cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}
