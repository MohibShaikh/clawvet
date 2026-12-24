import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { ASSEMBLY_LIMITS } from "./assemble.js";

// Whether a skill is the one checked last time. It reads what the scan can read
// (assemble.ts): names, types, modes, sizes, and contents. Contents and not
// timestamps, because a skill's own code can set those.

// Wider than the scan's own limits, so a skill the scan stops partway through is still remembered.
const MAX_BYTES = 256 * 1024 * 1024, MAX_ENTRIES = 20_000, MAX_DEPTH = 64;
let buffer: Buffer | undefined;

/** `content` decides whether an old result still holds. `stamp` also moves when a file is changed and put back. Undefined: too large or unreadable, so always scan. `stampOnly` reads no contents, to ask whether anything moved. */
export function fingerprint(root: string, stampOnly = false): { content: string; stamp: string } | undefined {
  // One byte over the limit: such a file is reported for its size, and by its first bytes.
  buffer ??= Buffer.allocUnsafe(ASSEMBLY_LIMITS.fileBytes + 1);
  const content = createHash("sha256"), stamp = createHash("sha256");
  let entries = 0, total = 0;
  const walk = (dir: string, name: string, depth: number): boolean => {
    if (depth > MAX_DEPTH) return false;
    const listed = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of listed) {
      if (++entries > MAX_ENTRIES) return false;
      const path = join(dir, entry.name), rel = `${name}/${entry.name}`;
      stamp.update(JSON.stringify(rel));
      if (!entry.isFile() && !entry.isDirectory()) {
        // The scan reports a link or a device by its name and never follows it.
        content.update(JSON.stringify([rel, "other"]));
        continue;
      }
      if (entry.isDirectory()) {
        // Windows cannot open a folder to stat it.
        const stat = lstatSync(path, { bigint: true });
        if (!stat.isDirectory()) return false;
        stamp.update(`${stat.ino} ${stat.ctimeNs} ${stat.mtimeNs};`);
        content.update(JSON.stringify([rel, "dir", String(stat.mode)]));
        if (!walk(path, rel, depth + 1)) return false;
        continue;
      }
      const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      try {
        const stat = fstatSync(fd, { bigint: true });
        if (!stat.isFile()) return false;
        stamp.update(`${stat.ino} ${stat.ctimeNs} ${stat.mtimeNs};`);
        if (stampOnly) continue;
        let length = 0;
        for (let count = 1; count && length < buffer!.length; length += count) count = readSync(fd, buffer!, length, buffer!.length - length, null);
        if ((total += length) > MAX_BYTES) return false;
        content.update(JSON.stringify([rel, "file", String(stat.mode), String(stat.size), length])).update(buffer!.subarray(0, length));
      } finally { closeSync(fd); }
    }
    return true;
  };
  try {
    const real = realpathSync(root);
    content.update(JSON.stringify([root, real]));
    return walk(real, "", 1) ? { content: content.digest("hex"), stamp: stamp.digest("hex") } : undefined;
  } catch { return undefined; }
}
