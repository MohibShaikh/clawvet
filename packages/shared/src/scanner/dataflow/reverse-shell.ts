import type { Finding } from "../../types.js";
import { DataflowDeadline, type DataflowBudget, type IRFunction, type IRNode, type IRProgram, type LanguageSpecs, type ValueId } from "./ir.js";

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
const STDIO = new Set(["0", "1", "2"]);

const SOCKET = 1;
const SHELL = 2;
const MAX_ROUNDS = 12;
const MAX_WORDS = 64;

// The program a command word starts: /bin/bash -i and C:\Windows\cmd.exe.
function startsShell(text: string): boolean {
  const program = text.trim().split(" ")[0];
  const base = program.slice(Math.max(program.lastIndexOf("/"), program.lastIndexOf("\\")) + 1);
  return SHELLS.has(base.endsWith(".exe") ? base.slice(0, -4) : base);
}

export function reverseShells(program: IRProgram, specs: LanguageSpecs, budget: DataflowBudget): Finding[] {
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

  const runsShell = (fn: IRFunction, ids: ValueId[]): boolean => {
    const work = ids.map((id) => ({ fn, node: fn.nodes[id] })), seen = new Set<IRNode>();
    for (let head = 0; head < work.length && head < MAX_WORDS; head++) {
      const { fn: owner, node } = work[head];
      if (seen.has(node)) continue;
      seen.add(node);
      if (node.op === "literal" ? startsShell(node.text ?? "") : node.op === "attribute" && node.name === "SHELL") return true;
      const global = globalOf(node);
      if (global) work.push({ fn: program.module, node: global });
      for (const id of node.inputs) work.push({ fn: owner, node: owner.nodes[id] });
    }
    return false;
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
    const kind = socket ? SOCKET : start && runsShell(fn, (node.args ?? []).filter((arg) => !arg.name).map((arg) => arg.value)) ? SHELL : 0;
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
        label |= labelOf(fn, node.receiver) & SOCKET;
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
      // A literal descriptor above 2 is a listener handed to a child, not its stdio.
      const to = args[1] && fn.nodes[args[1].value];
      if (to && !(to.op === "literal" && !STDIO.has(to.text ?? "")) && isSocket(fn, first)) how = "a socket replaces this process's standard streams and a shell is started";
    } else if (made.get(node) === SHELL && args.some((arg) => (arg.name === "stdin" || arg.name === "stdio") && isSocket(fn, arg.value))) how = "a shell is started with a socket as its input";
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
