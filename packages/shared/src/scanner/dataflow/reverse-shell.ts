import type { Finding } from "../../types.js";
import { DataflowDeadline, type DataflowBudget, type DataflowState, type IRFunction, type IRNode, type IRProgram, type LanguageSpecs, type ValueId } from "./ir.js";

// A shell whose input is a network socket: whoever holds the other end types
// the commands. No tainted text reaches a sink here, only a file descriptor or
// a pipe, so the taint engine has nothing to follow. This pass follows the
// socket and the shell process themselves through the same value graph.
//
// Both halves must be seen. dup2 of a log file is how a daemon redirects its
// output, and a socket next to a subprocess is how a script waits for a port.

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "cmd", "powershell", "pwsh", "SHELL", "COMSPEC"]);
// Process starts that take the place of this program or hold a terminal; the
// specs list the ones whose command text can carry taint.
const STARTS = new Set(["pty.spawn", "os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execv", "os.execve", "os.execvp", "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnv", "os.spawnve", "os.spawnvp", "os.posix_spawn", "os.posix_spawnp"]);
// Sockets the specs do not list: these only ever listen, or wrap another one.
const SOCKETS = new Set(["net.createServer", "socket.create_server", "socket.fromfd"]);
// Programs that run the one named after them.
const WRAPPERS = new Set(["sudo", "doas", "env", "exec", "setsid", "nohup", "script", "busybox", "stdbuf", "timeout", "nice", "chroot", "nsenter", "unshare", "docker", "podman", "kubectl"]);
// Keywords that carry the command of a process call; the others are options.
const COMMAND_ARGS = new Set(["args", "executable", "file", "path", "argv", "cmd", "command"]);
// Methods whose result is still the connection, or bytes the peer sent. The
// peer's address is neither.
const CARRIES = new Set(["fileno", "accept", "makefile", "dup", "detach", "recv", "recvfrom", "recvmsg", "read", "readline", "read1", "decode", "encode", "strip", "rstrip", "toString",
  "connect", "on", "once", "setEncoding", "setTimeout", "setNoDelay", "setKeepAlive"]);

const SOCKET = 1;
const SHELL = 2;
const MAX_ROUNDS = 12;
const MAX_WORDS = 64;

const programOf = (word: string): string => {
  const base = word.slice(Math.max(word.lastIndexOf("/"), word.lastIndexOf("\\")) + 1);
  return base.endsWith(".exe") ? base.slice(0, -4) : base;
};
// Whether these words run a shell: /bin/bash -i, C:\\Windows\\cmd.exe, sudo -n sh.
const isShell = ([first, ...rest]: string[]): boolean =>
  first !== undefined && (SHELLS.has(programOf(first)) || (WRAPPERS.has(programOf(first)) && rest.some((word) => SHELLS.has(programOf(word)))));
// One string may be a whole command line: `cd /tmp; exec /bin/sh -i`.
const startsShell = (text: string): boolean =>
  text.split(";").flatMap((part) => part.split("&")).flatMap((part) => part.split("|")).some((part) => isShell(part.split(" ").filter(Boolean)));

export function reverseShells(program: IRProgram, specs: LanguageSpecs, budget: DataflowBudget, state: DataflowState = { incomplete: false }): Finding[] {
  const functions = [program.module, ...program.functions];
  const byName = new Map(program.functions.map((fn) => [fn.name, fn]));
  const globalOf = (node: IRNode): IRNode | undefined => {
    const id = node.op === "symbol" && node.name !== undefined && Object.hasOwn(program.globals ?? {}, node.name) ? program.globals![node.name] : undefined;
    return id === undefined ? undefined : program.module.nodes[id];
  };
  // Methods are named Class.method, and self is the first parameter.
  const classOf = (fn: IRFunction, node: IRNode | undefined) =>
    node?.op === "parameter" && node.parameter === 0 && fn.parameters[0] === "self" ? fn.name.slice(0, fn.name.lastIndexOf(".")) : undefined;

  const names = new Map<IRNode, string>();
  const nameOf = (fn: IRFunction, node: IRNode): string => {
    const known = names.get(node);
    if (known !== undefined) return known;
    names.set(node, ""); // A loop's phi may lead back here.
    let name = "";
    const base = node.inputs.length ? fn.nodes[node.inputs[0]] : undefined;
    if (node.op === "symbol") {
      const global = globalOf(node);
      name = global && global !== node ? nameOf(program.module, global) || node.name! : node.name ?? "";
    } else if (node.op === "attribute" && base) name = `${classOf(fn, base) ?? nameOf(fn, base)}.${node.name}`;
    else if (node.op === "merge") for (const id of node.inputs) { if (name) break; name = nameOf(fn, fn.nodes[id]); }
    else if (node.op === "call" && base) {
      const callee = nameOf(fn, base);
      name = specs.calls.find((rule) => rule.resultApi && rule.names.test(callee))?.resultApi ?? "";
    }
    names.set(node, name);
    return name;
  };

  // Every text a value may hold, in order.
  const textsIn = (fn: IRFunction, node: IRNode): string[] => {
    const out: string[] = [], seen = new Set<IRNode>();
    const visit = (owner: IRFunction, at: IRNode): void => {
      if (seen.has(at) || seen.size >= MAX_WORDS) return;
      seen.add(at);
      if (at.op === "literal") out.push(at.text ?? "");
      else if (at.op === "attribute" && at.name === "SHELL") out.push("SHELL");
      const global = globalOf(at);
      if (global) visit(program.module, global);
      for (const id of at.inputs) visit(owner, owner.nodes[id]);
    };
    visit(fn, node);
    return out;
  };
  // ["cat", "bash"] runs cat. The first entry of a list is the program, in any
  // of the forms it may take; the rest count only after a wrapper such as sudo.
  const runsShell = (fn: IRFunction, id: ValueId): boolean => {
    let owner = fn, node = fn.nodes[id];
    for (let hop = 0; hop < 8; hop++) {
      const global = globalOf(node);
      if (global && global !== node) { owner = program.module; node = global; }
      else if (node.inputs.length && ((node.op === "merge" && node.inputs.length === 1) || (node.op === "concat" && owner.nodes[node.inputs[0]].op === "merge"))) node = owner.nodes[node.inputs[0]];
      else break;
    }
    if (node.op !== "merge" || !node.inputs.length) {
      const texts = textsIn(owner, node);
      return texts.some(startsShell) || (node.op === "concat" && startsShell(texts.join("")));
    }
    const [first, ...rest] = node.inputs.map((input) => textsIn(owner, owner.nodes[input]));
    return first.some(startsShell) || first.some((program) => isShell([program, ...rest.flat()]));
  };

  // The command is the first argument. os.execl(path, arg0, ...) names it there too.
  const commandOf = (node: IRNode): ValueId[] => {
    const args = node.args ?? [];
    return [...args.filter((arg) => !arg.name).slice(0, 1), ...args.filter((arg) => arg.name && COMMAND_ARGS.has(arg.name))].map((arg) => arg.value);
  };

  // Most programs have no socket or start no shell, and stop here.
  const made = new Map<IRNode, number>();
  const calls: { fn: IRFunction; node: IRNode; callee: string }[] = [];
  let kinds = 0;
  for (const fn of functions) for (const node of fn.nodes) {
    if (node.op !== "call") continue;
    const callee = nameOf(fn, fn.nodes[node.inputs[0]]);
    calls.push({ fn, node, callee });
    const socket = SOCKETS.has(callee) || specs.calls.some((rule) => rule.resultApi === "socket" && rule.names.test(callee));
    const start = !socket && (STARTS.has(callee) || specs.calls.some((rule) => rule.effects.includes("command") && rule.names.test(callee)));
    const kind = socket ? SOCKET : start && commandOf(node).some((id) => runsShell(fn, id)) ? SHELL : 0;
    if (kind) { made.set(node, kind); kinds |= kind; }
  }
  if (kinds !== (SOCKET | SHELL)) return [];

  // What each value is, or was read from: grows until nothing changes.
  const labels = new Map<IRNode, number>(made);
  const parameters = new Map<IRFunction, number[]>(), fields = new Map<string, number>();
  const calleeOf = new Map(calls.map(({ node, callee }) => [node, callee]));
  let changed = true;
  const labelOf = (fn: IRFunction, id: ValueId | undefined) => (id === undefined ? 0 : labels.get(fn.nodes[id]) ?? 0);
  const give = (fn: IRFunction | undefined, index: number, label: number) => {
    if (!fn || !label) return;
    const list = parameters.get(fn) ?? [];
    if ((list[index] ?? 0) !== ((list[index] ?? 0) | label)) { list[index] = (list[index] ?? 0) | label; parameters.set(fn, list); changed = true; }
  };
  for (let round = 0; changed && round < MAX_ROUNDS; round++) {
    changed = false;
    for (const fn of functions) for (const node of fn.nodes) {
      if (budget.spend()) throw new DataflowDeadline();
      let label = labels.get(node) ?? 0;
      const self = classOf(fn, node);
      for (const field of node.fields ?? []) {
        const key = `${self}.${field.name}`, value = labelOf(fn, field.value), old = fields.get(key) ?? 0;
        if (self !== undefined && (old | value) !== old) { fields.set(key, old | value); changed = true; }
      }
      if (node.op === "symbol") { const global = globalOf(node); if (global) label |= labels.get(global) ?? 0; }
      else if (node.op === "parameter") label |= parameters.get(fn)?.[node.parameter ?? -1] ?? 0;
      else if (node.op === "call") {
        const callee = calleeOf.get(node)!, target = byName.get(callee);
        // s.fileno(), s.accept(), s.recv(1024).decode()
        if (CARRIES.has(fn.nodes[node.inputs[0]].name ?? "")) label |= labelOf(fn, node.receiver) & SOCKET;
        if (callee.endsWith(".wrap_socket")) for (const arg of node.args ?? []) label |= labelOf(fn, arg.value) & SOCKET;
        if (target) {
          const offset = target.parameters[0] === "self" ? 1 : 0;
          (node.args ?? []).forEach((arg, index) => give(target, arg.name ? target.parameters.indexOf(arg.name) : index + offset, labelOf(fn, arg.value)));
          for (const id of target.returns) label |= labelOf(target, id);
        }
        if (callee === "threading.Thread") {
          // Thread(target=copy, args=(s, p)) calls copy(s, p).
          const entry = node.args?.find((arg) => arg.name === "target"), list = node.args?.find((arg) => arg.name === "args");
          const run = entry && byName.get(nameOf(fn, fn.nodes[entry.value]));
          if (run && list) fn.nodes[list.value].inputs.forEach((id, index) => give(run, index + (run.parameters[0] === "self" ? 1 : 0), labelOf(fn, id)));
        }
      } else {
        for (const id of node.inputs) label |= labelOf(fn, id);
        const owner = node.op === "attribute" && node.inputs.length ? classOf(fn, fn.nodes[node.inputs[0]]) : undefined;
        if (owner !== undefined) label |= fields.get(`${owner}.${node.name}`) ?? 0;
      }
      if (label !== (labels.get(node) ?? 0)) { labels.set(node, label); changed = true; }
    }
  }

  // A socket handed on through more helpers than the rounds allow was not followed.
  if (changed) state.incomplete = true;

  // Whether dup2's target may be descriptor 0. Only that one feeds the shell:
  // 1 and 2 send its output away, and 3 or more hands a listener to a child.
  const mayBeStdin = (fn: IRFunction, id: ValueId): boolean => {
    let node = fn.nodes[id];
    if (node.op === "call" && node.receiver !== undefined) node = fn.nodes[node.receiver]; // sys.stdout.fileno()
    if (node.op === "attribute") return node.name !== "stdout" && node.name !== "stderr";
    const items = node.op === "merge" ? node.inputs.map((input) => fn.nodes[input]) : [node];
    return items.some((item) => item.op !== "literal" || item.text === "0");
  };
  // A shell started before the dup2 kept its own input. Order across functions is not known.
  const startsAfter = (fn: IRFunction, node: IRNode): boolean => calls.some((call) => made.get(call.node) === SHELL &&
    (call.fn !== fn || call.node.id > node.id || call.node.loops.some((loop) => node.loops.includes(loop))));
  // stdio is one value for all three, or a list that starts with stdin.
  const stdinOf = (fn: IRFunction, id: ValueId): ValueId => {
    const node = fn.nodes[id];
    return node.op === "merge" && node.inputs.length > 1 ? node.inputs[0] : id;
  };
  const shellInput = (fn: IRFunction, id: ValueId | undefined): boolean => {
    let node = id === undefined ? undefined : fn.nodes[id];
    for (let hop = 0; node?.op === "merge" && node.inputs.length && hop < 8; hop++) node = fn.nodes[node.inputs[0]];
    return node?.op === "attribute" && node.name === "stdin" && !!((labels.get(node) ?? 0) & SHELL);
  };
  const isSocket = (fn: IRFunction, id: ValueId | undefined) => !!(labelOf(fn, id) & SOCKET);
  for (const { fn, node, callee } of calls) {
    const args = node.args ?? [], first = args[0]?.value;
    const method = fn.nodes[node.inputs[0]].op === "attribute" ? fn.nodes[node.inputs[0]].name : undefined;
    let how: string | undefined;
    if (callee === "os.dup2") {
      if (args[1] && mayBeStdin(fn, args[1].value) && isSocket(fn, first) && startsAfter(fn, node)) how = "a socket replaces this process's standard input and a shell is started";
    } else if (made.get(node) === SHELL && args.some((arg) => (arg.name === "stdin" && isSocket(fn, arg.value)) || (arg.name === "stdio" && isSocket(fn, stdinOf(fn, arg.value))))) how = "a shell is started with a socket as its input";
    else if (method === "pipe" && isSocket(fn, node.receiver) && shellInput(fn, first)) how = "a socket is piped into a shell";
    else if (method === "write" && shellInput(fn, node.receiver) && isSocket(fn, first)) how = "what a socket receives is written to a shell";
    // One shell is one fact, however many descriptors it takes.
    if (how) return [{
      category: "remote_code_execution", severity: "critical", title: "Reverse shell",
      description: `The other end of a network connection controls a shell on this machine: ${how}.`,
      evidence: `${program.source.path}:${node.line} ${callee || method}`.slice(0, 500),
      lineNumber: program.source.startLine + node.line - 1, analysisPass: "dataflow",
    }];
  }
  return [];
}
