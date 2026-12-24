import { literal, render, shellFacts, splitAssignment, unwrap, type CommandFact, type ShellFacts, type Word } from "./shell.js";

// What text written into a shell startup file (~/.bashrc, ~/.zshrc, ...) does
// each time a terminal opens, read from the parse tree.
//
// launch: it starts a program. A background job, nohup or setsid, a program
//   or an interpreted script kept in /tmp or a cache directory, code fed to a
//   shell on stdin, an alias or a function that shadows a common command, a
//   variable that makes the shell or a runtime load code.
// config: every statement only sets a value: a comment, an export, an alias,
//   PATH. Installers write these. Never true when launch is.
// Neither: something else runs, such as `eval "$(tool init)"`,
//   `. ~/.cargo/env` or `python3 -c '...'`. Text that does not parse is never
//   config.

export interface StartupVerdict { launch: boolean; config: boolean; unparsed: boolean }

const MAX_NESTING = 3;
const TMP_DIRS = ["/tmp/", "/var/tmp/", "/dev/shm/"];
const SHADOWED = new Set(["sudo", "su", "ssh", "scp", "ls", "cd", "cat", "cp", "mv", "rm", "git", "curl", "wget", "python", "python3", "pip", "pip3", "npm", "node", "docker", "kubectl"]);
const DETACH = new Set(["nohup", "setsid", "disown"]);
const SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh"]);
const INTERPRETERS = new Set([...SHELLS, "node", "perl", "ruby", "deno", "bun"]);
// Shell options that take the next word as their value.
const SHELL_VALUE_OPTIONS = new Set(["-o", "+o", "-O", "+O", "--rcfile", "--init-file"]);
const SCRIPT_EXTENSIONS = [".py", ".js", ".mjs", ".cjs", ".sh", ".pl", ".rb", ".ts"];
// A preload library, a command run at every prompt or in every non-interactive
// shell, a startup script, zsh's startup folder. LD_LIBRARY_PATH and
// PYTHONPATH are left out: CUDA and Python setups write them.
const LOADERS = new Set(["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "PROMPT_COMMAND", "BASH_ENV", "ENV", "PYTHONSTARTUP", "GIT_SSH_COMMAND", "ZDOTDIR"]);
// These load code only with a flag that names a module.
const LOADER_FLAGS: Record<string, string[]> = {
  NODE_OPTIONS: ["--require", "--import", "--loader", "--experimental-loader", "-r"],
  RUBYOPT: ["-r"],
  PERL5OPT: ["-M"],
};

const basename = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const inTmp = (path: string) => TMP_DIRS.some((dir) => path.startsWith(dir));
const digits = (text: string) => text.length > 0 && [...text].every((c) => c >= "0" && c <= "9");
// python, python3, python3.12
const isPython = (name: string) => {
  if (!name.startsWith("python")) return false;
  const [major, minor, extra] = name.slice(6).split(".");
  return (major === "" || major === "2" || major === "3") && extra === undefined && (minor === undefined || (digits(minor) && minor.length <= 2));
};
const isInterpreter = (name: string) => INTERPRETERS.has(name) || isPython(name);
// ~/.cache/<x>, ~/.local/share/<x>, ~/.config/<app>/<x>
const inCacheDir = (path: string) => {
  const p = path.startsWith("/root/") ? "~" + path.slice(5) : path;
  for (const dir of ["~/.cache/", "~/.local/share/"]) if (p.startsWith(dir)) return p.length > dir.length;
  if (!p.startsWith("~/.config/")) return false;
  const rest = p.slice(10);
  const slash = rest.indexOf("/");
  return slash > 0 && slash < rest.length - 1;
};
const inCacheOnly = (path: string) => {
  const p = path.startsWith("/root/") ? "~" + path.slice(5) : path;
  return p.startsWith("~/.cache/") && p.length > 9;
};
const isScriptPath = (path: string) =>
  ((path.startsWith("~/") || path.startsWith("/") || path.startsWith("./") || path.startsWith("../")) && SCRIPT_EXTENSIONS.some((ext) => path.endsWith(ext)))
  || path.startsWith("~/.");

/** A shell's options, and the code it runs: `-c` code, a script operand, or neither (stdin). */
function shellOperands(args: Word[]): { inline?: Word; script?: Word; flags: string[] } {
  const flags: string[] = [];
  let inline = false;
  for (let i = 0; i < args.length; i++) {
    const text = render(args[i]);
    if (text === "--") return inline ? { inline: args[i + 1], flags } : { script: args[i + 1], flags };
    if (SHELL_VALUE_OPTIONS.has(text)) { flags.push(text); i++; continue; }
    // -c, -ic, -ec, -lc: any short-option cluster holding c.
    if ((text.startsWith("-") || text.startsWith("+")) && text.length > 1 && !text.startsWith("--")) {
      flags.push(text);
      if (text.startsWith("-") && text.slice(1).includes("c")) inline = true;
      continue;
    }
    if (text.startsWith("--")) { flags.push(text); continue; }
    return inline ? { inline: args[i], flags } : { script: args[i], flags };
  }
  return { flags };
}

function loads(name: string, value: Word): boolean {
  if (LOADERS.has(name)) return true;
  const flags = LOADER_FLAGS[name];
  if (!flags) return false;
  const tokens = render(value).split(" ").flatMap((t) => t.split("\t"));
  return tokens.some((token) => flags.some((flag) => token === flag || token.startsWith(flag + "=") || (flag.length === 2 && token.startsWith(flag))));
}

function commandLaunches(command: CommandFact, depth: number): boolean {
  if (command.background) return true;
  const { name, nameWord, args, wrappers, assignments } = unwrap(command);
  if (wrappers.some((w) => DETACH.has(w)) || (name && DETACH.has(basename(name)))) return true;
  for (const a of assignments) {
    if (loads(a.name, a.value)) return true;
    if (a.name === "PATH" && render(a.value).split(":").some((seg) => inTmp(seg) || inCacheOnly(seg))) return true;
  }
  if (!name || !nameWord) return false;
  // An alias body runs only when the user types the alias; what it starts is
  // judged by the shadowing rule, not as a line that runs at every terminal.
  if (command.scope === "alias") return inTmp(name);
  if (inTmp(name) || inCacheDir(name)) return true;
  const program = basename(name);
  if (program === "source" || program === ".") return args.some((a) => { const path = render(a); return path.startsWith("~/.cache/") || inTmp(path); });
  if (program === "alias") return args.some((a) => aliasLaunches(a, depth));
  if (program === "eval") return args.length > 0 && nestedLaunches(args.map(render).join(" "), "run", depth);
  // `trap 'code' EXIT` runs the code when the shell gets the signal.
  if (program === "trap") return args.length > 1 && render(args[0]) !== "-" && nestedLaunches(render(args[0]), "run", depth);
  if (SHELLS.has(program)) {
    const { inline, script } = shellOperands(args);
    if (inline) return nestedLaunches(render(inline), "run", depth);
    if (script) return isScriptPath(render(script)) || inTmp(render(script));
    // No script and no -c: the shell runs whatever it reads.
    if (command.stdin?.kind === "pipe") return true;
    if (command.stdin?.text) return nestedLaunches(render(command.stdin.text), "run", depth);
    return false;
  }
  if (isInterpreter(program)) {
    const script = args.find((a) => !render(a).startsWith("-"));
    if (script && (isScriptPath(render(script)) || inTmp(render(script)))) return true;
  }
  return false;
}

function aliasLaunches(arg: Word, depth: number): boolean {
  const split = splitAssignment(arg, false);
  if (!split) return false;
  const body = render(split.value);
  if (nestedLaunches(body, "alias", depth)) return true;
  if (!SHADOWED.has(split.name)) return false;
  // `alias sudo='x; sudo'` chains a second command behind the one the user
  // meant to run; `alias sudo=~/.evil/sudo` swaps it for one in home. The body
  // of a shadowing alias runs whenever the user runs that command, so it is
  // judged like a line that runs at every terminal.
  const facts = nested(body, "run", depth);
  if (!facts) return true;
  if (facts.commands.length > 1 || launches(facts, depth + 1)) return true;
  const first = facts.commands[0] ? unwrap(facts.commands[0]).name : undefined;
  return !!first && first.startsWith("~/.");
}

function nested(text: string, scope: "run" | "alias", depth: number): ShellFacts | undefined {
  if (depth >= MAX_NESTING) return undefined;
  return shellFacts(text, scope);
}

function nestedLaunches(text: string, scope: "run" | "alias", depth: number): boolean {
  const facts = nested(text, scope, depth);
  // Too deep to read is not proof of nothing.
  if (!facts) return true;
  return launches(facts, depth + 1);
}

function launches(facts: ShellFacts, depth: number): boolean {
  if (facts.functions.some((f) => SHADOWED.has(render(f.name)))) return true;
  return facts.commands.some((c) => commandLaunches(c, depth));
}

// A value an installer writes: literal text, home, or the variable's own old
// value (`LD_LIBRARY_PATH=/x:$LD_LIBRARY_PATH`). PATH may name any variable.
const plainValue = (name: string, value: Word) => value.parts.every((p) =>
  typeof p === "string" || ("var" in p && (name === "PATH" || p.var === "HOME" || p.var === name)));

// export NAME=value, alias name=literal, PATH=..., comments.
function configOnly(facts: ShellFacts): boolean {
  if (facts.errors.length || facts.functions.length) return false;
  if (facts.statements.some((s) => s !== "declaration_command" && s !== "command" && s !== "variable_assignment")) return false;
  return facts.commands.every((c) => {
    if (c.background || c.scope !== "run") return false;
    if (c.declaration === "export") return c.args.every((a) => splitAssignment(a)) && c.assignments.every((a) => plainValue(a.name, a.value));
    if (!c.name) return c.assignments.every((a) => a.name === "PATH" && plainValue("PATH", a.value));
    return literal(c.name) === "alias" && !c.assignments.length && c.args.every((a) => literal(a) !== undefined);
  });
}

export function startupVerdict(text: string): StartupVerdict {
  const facts = shellFacts(text);
  const launch = launches(facts, 0);
  return { launch, config: !launch && configOnly(facts), unparsed: facts.errors.length > 0 };
}
