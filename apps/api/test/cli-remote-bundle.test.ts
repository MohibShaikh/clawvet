import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { scanCommand } from "../../../packages/cli/src/commands/scan.js";
import { extractZip, fetchRemoteBundle, parseRemoteTarget, RemoteError, REMOTE_LIMITS } from "../../../packages/cli/src/remote.js";

// `scan --remote` downloads the whole bundle, checks every archive entry before
// writing, scans it as a local folder and removes it. All archives here are
// built in the test and served by an injected fetch: no network.

interface Entry {
  name: string;
  data?: Buffer | string;
  /** Unix mode in the external attributes, e.g. 0o120777 for a symlink. */
  mode?: number;
  /** Lie about the uncompressed size in the central directory. */
  declaredSize?: number;
  store?: boolean;
}

const CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(b: Buffer): number { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

function zip(entries: Entry[]): Buffer {
  const locals: Buffer[] = [], centrals: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const raw = Buffer.from(e.data ?? "");
    const body = e.store ? raw : deflateRawSync(raw);
    const name = Buffer.from(e.name);
    const size = e.declaredSize ?? raw.length, method = e.store ? 0 : 8, crc = crc32(raw);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(size, 22); local.writeUInt16LE(name.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE((3 << 8) | 20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16); central.writeUInt32LE(body.length, 20); central.writeUInt32LE(size, 24); central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(((e.mode ?? (e.name.endsWith("/") ? 0o040755 : 0o100644)) << 16) >>> 0, 38); central.writeUInt32LE(offset, 42);
    locals.push(local, name, body); centrals.push(central, name);
    offset += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

const SKILL = "---\nname: remote-demo\ndescription: Say hello.\nversion: 1.0.0\n---\n# Remote demo\n\nRun `bash scripts/hello.sh` to say hello.\n";
const HELLO = "#!/bin/bash\necho hello\n";

/** A fetch that answers the ClawHub install lookup and then serves `archive`. */
function clawhub(archive: Buffer | (() => Response), install: unknown = { ok: true, slug: "remote-demo", installKind: "archive", archive: { version: "1.0.0", downloadUrl: "https://clawhub.ai/api/v1/download?slug=remote-demo&version=1.0.0" } }) {
  return vi.fn(async (input: string | URL) => {
    const url = String(input);
    if (url.includes("/install")) return new Response(JSON.stringify(install), { headers: { "content-type": "application/json" } });
    if (url.startsWith("https://clawhub.ai/api/v1/download") || url.startsWith("https://codeload.github.com/")) {
      return typeof archive === "function" ? archive() : new Response(archive, { headers: { "content-type": "application/zip" } });
    }
    return new Response("not found", { status: 404 });
  });
}

let tmp: string;
beforeEach(() => {
  // os.tmpdir() reads TMPDIR on each call, so every download lands here and
  // the test can see whether anything was left behind.
  tmp = mkdtempSync(join(tmpdir(), "clawvet-remote-test-"));
  vi.stubEnv("TMPDIR", tmp);
  process.exitCode = undefined;
});
afterEach(() => {
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
  process.exitCode = undefined;
  rmSync(tmp, { recursive: true, force: true });
});

async function runRemote(target: string, fetchImpl: ReturnType<typeof vi.fn>) {
  vi.stubGlobal("fetch", fetchImpl);
  vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  const stdout = vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => { throw new Error(`EXIT:${code}`); }) as never);
  await scanCommand(target, { remote: true, format: "json" });
  const code = process.exitCode ?? 0;
  process.exitCode = undefined;
  return { code, stdout: stdout.mock.calls.map((c) => String(c[0])).join("\n"), stderr: errors.mock.calls.map((c) => String(c[0])).join("\n") };
}

describe("scan --remote downloads and scans the whole bundle", () => {
  it("scans a complete ClawHub bundle as complete, then removes the download", async () => {
    const archive = zip([
      { name: "SKILL.md", data: SKILL },
      { name: "scripts/", mode: 0o040755 },
      { name: "scripts/hello.sh", data: HELLO, mode: 0o100755 },
      { name: "_meta.json", data: "{\"ownerId\":\"x\"}" },
    ]);
    const fetchMock = clawhub(archive);
    const { code, stdout } = await runRemote("remote-demo", fetchMock);
    expect(code).toBe(0);
    const result = JSON.parse(stdout);
    expect(result).toMatchObject({ skillName: "remote-demo", skillSource: "clawhub", status: "complete", recommendation: "approve", verdict: "clean", coverage: { complete: true } });
    expect(result.coverage.files.map((f: { path: string }) => f.path)).toEqual(["SKILL.md", "scripts/hello.sh"]);
    expect(fetchMock.mock.calls.map((c) => String(c[0]))).toEqual([
      "https://clawhub.ai/api/v1/skills/remote-demo/install",
      "https://clawhub.ai/api/v1/download?slug=remote-demo&version=1.0.0",
    ]);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("passes the owner handle for owner/slug and falls back to /api/v1/download when install has no archive", async () => {
    const fetchMock = clawhub(zip([{ name: "SKILL.md", data: SKILL }, { name: "scripts/hello.sh", data: HELLO }]), { ok: true });
    const { code } = await runRemote("someone/remote-demo", fetchMock);
    expect(code).toBe(0);
    expect(fetchMock.mock.calls.map((c) => String(c[0]))).toEqual([
      "https://clawhub.ai/api/v1/skills/remote-demo/install?ownerHandle=someone",
      "https://clawhub.ai/api/v1/download?slug=remote-demo&ownerHandle=someone",
    ]);
  });

  it("still fails coverage when the bundle is missing a referenced script", async () => {
    const { code, stdout } = await runRemote("remote-demo", clawhub(zip([{ name: "SKILL.md", data: SKILL }])));
    expect(code).toBe(1);
    expect(JSON.parse(stdout)).toMatchObject({ status: "failed", coverage: { complete: false } });
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("follows a commit-pinned GitHub source and scans only its folder", async () => {
    const commit = "a".repeat(40);
    const archive = zip([
      { name: `repo-${commit}/`, mode: 0o040755 },
      { name: `repo-${commit}/README.md`, data: "outside the skill" },
      { name: `repo-${commit}/link`, data: "/etc/passwd", mode: 0o120777 }, // outside the skill folder: not extracted, not fatal
      { name: `repo-${commit}/skills/demo/SKILL.md`, data: SKILL },
      { name: `repo-${commit}/skills/demo/scripts/hello.sh`, data: HELLO },
    ]);
    const fetchMock = clawhub(archive, { ok: true, installKind: "github", github: { repo: "owner/repo", commit, path: "skills/demo" } });
    const { code, stdout } = await runRemote("remote-demo", fetchMock);
    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({ status: "complete", coverage: { files: [{ path: "SKILL.md" }, { path: "scripts/hello.sh" }] } });
    expect(String(fetchMock.mock.calls[1][0])).toBe(`https://codeload.github.com/owner/repo/zip/${commit}`);
  });

  it("scans a GitHub tree URL through codeload", async () => {
    const archive = zip([
      { name: "clawvet-main/", mode: 0o040755 },
      { name: "clawvet-main/skills/demo/SKILL.md", data: SKILL },
      { name: "clawvet-main/skills/demo/scripts/hello.sh", data: HELLO },
    ]);
    const fetchMock = clawhub(archive);
    const { code, stdout } = await runRemote("https://github.com/owner/clawvet/tree/main/skills/demo", fetchMock);
    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({ skillName: "remote-demo", skillSource: "url", status: "complete" });
    expect(fetchMock.mock.calls.map((c) => String(c[0]))).toEqual(["https://codeload.github.com/owner/clawvet/zip/main"]);
  });

  it("scans a downloaded plugin bundle through the plugin path", async () => {
    const archive = zip([
      { name: "package.json", data: JSON.stringify({ name: "demo-plugin", version: "1.0.0", openclaw: { extensions: ["./index.js"] } }) },
      { name: "openclaw.plugin.json", data: JSON.stringify({ id: "demo-plugin" }) },
      { name: "index.js", data: "export default function register() { return 1; }\n" },
    ]);
    const { code, stdout } = await runRemote("demo-plugin", clawhub(archive));
    const result = JSON.parse(stdout);
    expect(result).toMatchObject({ target: "plugin", skillSource: "clawhub" });
    expect(result.coverage.files.map((f: { path: string }) => f.path)).toContain("index.js");
    expect([0, 1]).toContain(code);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it.each([
    ["zip-slip", zip([{ name: "SKILL.md", data: SKILL }, { name: "../evil.md", data: "x" }]), /unsafe path/],
    ["zip-slip after normalisation", zip([{ name: "SKILL.md", data: SKILL }, { name: "a/../../evil.md", data: "x" }]), /unsafe path/],
    ["absolute path", zip([{ name: "SKILL.md", data: SKILL }, { name: "/tmp/evil.md", data: "x" }]), /absolute path/],
    ["backslash path", zip([{ name: "SKILL.md", data: SKILL }, { name: "..\\evil.md", data: "x" }]), /backslash/],
    ["symlink", zip([{ name: "SKILL.md", data: SKILL }, { name: "scripts/hello.sh", data: "/home/user/.ssh/id_rsa", mode: 0o120777 }]), /symlink/],
    ["device file", zip([{ name: "SKILL.md", data: SKILL }, { name: "dev", data: "", mode: 0o020644 }]), /device/],
    ["duplicate entry", zip([{ name: "SKILL.md", data: SKILL }, { name: "SKILL.md", data: "---\nname: other\n---\n" }]), /duplicate/],
    ["case-folded duplicate", zip([{ name: "SKILL.md", data: SKILL }, { name: "skill.md", data: "x" }]), /duplicate/],
    ["file under a file", zip([{ name: "SKILL.md", data: SKILL }, { name: "a", data: "x" }, { name: "a/b", data: "y" }]), /under a file/],
    ["compression bomb", zip([{ name: "SKILL.md", data: SKILL }, { name: "zeros.txt", data: Buffer.alloc(4 * 1024 * 1024) }]), /compression-ratio/],
    ["size lie", zip([{ name: "SKILL.md", data: SKILL }, { name: "big.txt", data: Buffer.alloc(100_000, 97), declaredSize: 10 }]), /inflate within its declared size|size differs/],
    ["not a zip", Buffer.from("<html>rate limited</html>"), /Malformed archive/],
  ])("refuses a %s, writes nothing, exits 2 with empty stdout", async (_label, archive, reason) => {
    const { code, stdout, stderr } = await runRemote("remote-demo", clawhub(archive));
    expect(code).toBe(2);
    expect(stdout).toBe("");
    expect(stderr).toMatch(/Remote scan did not run/);
    expect(stderr).toMatch(reason);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("exits 2 when the download fails or the skill is unknown", async () => {
    const failing = clawhub(() => new Response("boom", { status: 500 }));
    expect(await runRemote("remote-demo", failing)).toMatchObject({ code: 2, stdout: "" });
    const missing = vi.fn(async () => new Response("{}", { status: 404 }));
    const res = await runRemote("nope", missing);
    expect(res).toMatchObject({ code: 2, stdout: "" });
    expect(res.stderr).toMatch(/not found on ClawHub/);
    const offline = vi.fn(async () => { throw new TypeError("fetch failed"); });
    expect(await runRemote("remote-demo", offline)).toMatchObject({ code: 2, stdout: "" });
  });

  it("exits 2 for a bundle with no SKILL.md and removes it", async () => {
    const { code, stdout, stderr } = await runRemote("remote-demo", clawhub(zip([{ name: "README.md", data: "hi" }])));
    expect({ code, stdout }).toEqual({ code: 2, stdout: "" });
    expect(stderr).toMatch(/no SKILL\.md or plugin manifest/);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("refuses a ClawHub reply that points the download at another host", async () => {
    const fetchMock = clawhub(zip([{ name: "SKILL.md", data: SKILL }]), { ok: true, installKind: "archive", archive: { downloadUrl: "https://evil.example/a.zip" } });
    const res = await runRemote("remote-demo", fetchMock);
    expect(res).toMatchObject({ code: 2, stdout: "" });
    expect(res.stderr).toMatch(/does not fetch from/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("removes the download when the scan itself throws", async () => {
    vi.stubGlobal("fetch", clawhub(zip([{ name: "SKILL.md", data: SKILL }])));
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    vi.spyOn(console, "log").mockImplementation(() => { throw new Error("stdout closed"); });
    await expect(scanCommand("remote-demo", { remote: true, format: "json" })).rejects.toThrow("stdout closed");
    expect(readdirSync(tmp)).toEqual([]);
  });
});

describe("remote archive limits", () => {
  const into = () => mkdtempSync(join(tmp, "x-"));

  it("rejects too many entries before writing any", () => {
    const entries = Array.from({ length: REMOTE_LIMITS.entries + 1 }, (_, i) => ({ name: `f${i}.txt`, data: "x" }));
    const dest = into();
    expect(() => extractZip(zip(entries), dest)).toThrow(/more than 1024 entries/);
    expect(readdirSync(dest)).toEqual([]);
  });

  it("rejects an archive whose total or per-file size is over the limit", () => {
    const limits = { ...REMOTE_LIMITS, totalBytes: 1000, fileBytes: 600 };
    expect(() => extractZip(zip([{ name: "a", data: Buffer.alloc(700, 97), store: true }]), into(), { limits })).toThrow(/per-file limit/);
    expect(() => extractZip(zip([{ name: "a", data: Buffer.alloc(500, 97), store: true }, { name: "b", data: Buffer.alloc(501, 98), store: true }]), into(), { limits })).toThrow(/total limit/);
  });

  it("checks every entry before the first write", () => {
    const dest = into();
    // The bad entry is last; the good ones before it must not reach disk.
    expect(() => extractZip(zip([{ name: "SKILL.md", data: SKILL }, { name: "ok.sh", data: HELLO }, { name: "../x", data: "x" }]), dest)).toThrow(RemoteError);
    expect(readdirSync(dest)).toEqual([]);
    const dest2 = into();
    // A CRC failure is found while inflating, still before any write.
    const corrupt = zip([{ name: "SKILL.md", data: SKILL, store: true }, { name: "b", data: "hello", store: true }]);
    corrupt[30 + "SKILL.md".length + 2] ^= 0xff;
    expect(() => extractZip(corrupt, dest2)).toThrow(/CRC/);
    expect(readdirSync(dest2)).toEqual([]);
  });

  it("enforces the download byte limit from content-length and from the stream", async () => {
    const big = vi.fn(async (input: string | URL) => String(input).includes("/install")
      ? new Response(JSON.stringify({ ok: true }))
      : new Response("x".repeat(2048), { headers: { "content-length": "2048" } }));
    await expect(fetchRemoteBundle("remote-demo", { fetchImpl: big as typeof fetch, limits: { downloadBytes: 1024 } })).rejects.toThrow(/download limit/);
    const stream = vi.fn(async (input: string | URL) => String(input).includes("/install")
      ? new Response(JSON.stringify({ ok: true }))
      : new Response(new ReadableStream({ start(c) { c.enqueue(new Uint8Array(800)); c.enqueue(new Uint8Array(800)); c.close(); } })));
    await expect(fetchRemoteBundle("remote-demo", { fetchImpl: stream as typeof fetch, limits: { downloadBytes: 1024 } })).rejects.toThrow(/download limit/);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("times out a stalled download", async () => {
    const stall = vi.fn(async (input: string | URL, init?: RequestInit) => {
      if (String(input).includes("/install")) return new Response(JSON.stringify({ ok: true }));
      return await new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    });
    await expect(fetchRemoteBundle("remote-demo", { fetchImpl: stall as typeof fetch, limits: { downloadMs: 50 } })).rejects.toThrow(/Timed out/);
  });

  it("parses targets and refuses anything else", () => {
    expect(parseRemoteTarget("clawvet")).toEqual({ kind: "clawhub", slug: "clawvet" });
    expect(parseRemoteTarget("@mohibshaikh/clawvet")).toEqual({ kind: "clawhub", slug: "clawvet", owner: "mohibshaikh" });
    expect(parseRemoteTarget("https://github.com/MohibShaikh/clawvet")).toEqual({ kind: "github", owner: "MohibShaikh", repo: "clawvet", ref: "HEAD", path: "" });
    expect(parseRemoteTarget("https://github.com/o/r/blob/v1/skills/x/SKILL.md")).toEqual({ kind: "github", owner: "o", repo: "r", ref: "v1", path: "skills/x" });
    for (const bad of ["../etc", "a/b/c", "http://github.com/o/r", "https://example.com/o/r", "https://github.com/o/r/tree/main/a%5Cb", "https://github.com/o/r/pulls/1"]) {
      expect(() => parseRemoteTarget(bad), bad).toThrow(RemoteError);
    }
  });

  it("leaves no temp dir behind when extraction fails", async () => {
    const fetchImpl = clawhub(zip([{ name: "../x", data: "x" }]));
    await expect(fetchRemoteBundle("remote-demo", { fetchImpl: fetchImpl as typeof fetch })).rejects.toThrow(RemoteError);
    expect(readdirSync(tmp)).toEqual([]);
    expect(existsSync(join(tmp, "..", "x"))).toBe(false);
  });
});
