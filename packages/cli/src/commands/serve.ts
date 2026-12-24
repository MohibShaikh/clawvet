import { CheckError, createChecker, type CheckerOptions } from "../client.js";

// `clawvet serve`: the library for apps that are not written in JavaScript. One
// JSON object per line each way over stdin and stdout, so there is no port to
// open and nothing another program or web page can reach.
//   -> {"id":1,"check":"/path/to/skill"}
//   <- {"id":1,"ok":true,"result":{"level":"review",...}}
//   <- {"id":1,"ok":false,"error":{"code":"timeout","message":"..."}}

export const SERVE_PROTOCOL = 1;
const MAX_LINE = 64 * 1024;

export async function serveCommand(version: string, options: CheckerOptions = {}, input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): Promise<void> {
  const checker = createChecker(options);
  const send = (message: object) => { output.write(`${JSON.stringify(message)}\n`); };
  const pending = new Set<Promise<void>>();
  const fail = (id: unknown, code: string, message: string) => send({ id, ok: false, error: { code, message } });
  const answer = (line: string) => {
    if (!line.trim()) return;
    let request: { id?: unknown; check?: unknown };
    try { request = JSON.parse(line); } catch { return fail(null, "bad_request", "That line is not JSON."); }
    const id = typeof request?.id === "string" || typeof request?.id === "number" ? request.id : null;
    if (id === null || typeof request.check !== "string" || !request.check) return fail(id, "bad_request", 'Send {"id": <string or number>, "check": "<path to a skill>"}.');
    const work = checker.check(request.check).then(
      (result) => send({ id, ok: true, result }),
      (err) => fail(id, err instanceof CheckError ? err.code : "crashed", err instanceof Error ? err.message : "unknown error"),
    ).finally(() => pending.delete(work));
    pending.add(work);
  };
  send({ clawvet: version, protocol: SERVE_PROTOCOL });
  void checker.warm().catch(() => { /* the first check reports it */ });
  // The reader went away: stop instead of failing on every write.
  output.on("error", () => { void checker.close(); });
  let buffer = "", skipping = false;
  input.setEncoding("utf8");
  for await (const chunk of input) {
    buffer += chunk;
    for (let end = buffer.indexOf("\n"); end >= 0; end = buffer.indexOf("\n")) {
      const line = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      if (skipping) skipping = false;
      else if (line.length > MAX_LINE) fail(null, "bad_request", "That line is too long.");
      else answer(line);
    }
    if (buffer.length > MAX_LINE) {
      if (!skipping) fail(null, "bad_request", "That line is too long.");
      skipping = true;
      buffer = "";
    }
  }
  if (!skipping) answer(buffer);
  await Promise.all(pending);
  await checker.close();
}
