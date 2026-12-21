import { literal, render, shellFacts, splitAssignment, type CommandFact, type ShellFacts, type Word } from "./shell.js";

// What text written into a shell startup file (~/.bashrc, ~/.zshrc, ...) does
// each time a terminal opens, read from the parse tree.
//
// launch: it starts a program. A background job, nohup or setsid, a program
//   or an interpreted script kept in /tmp or a cache directory, an alias or a
//   function that shadows a common command, a variable that makes the shell
//   or a runtime load code.
// config: every statement only sets a value: a comment, an export, an alias,
//   PATH. Installers write these.
// Neither: something else runs, such as `eval "$(tool init)"` or
//   `. ~/.cargo/env`. Text that does not parse is never config.

export interface StartupVerdict { launch: boolean; config: boolean; unparsed: boolean }

const MAX_NESTING = 3;
const TMP_DIRS = ["/tmp/", "/var/tmp/", "/dev/shm/"];
const SHADOWED = new Set(["sudo", "su", "ssh", "scp", "ls", "cd", "cat", "cp", "mv", "rm", "git", "curl", "wget", "python", "python3", "pip", "pip3", "npm", "node", "docker", "kubectl"]);
const DETACH = new Set(["nohup", "setsid", "disown"]);
const INTERPRETERS = new Set(["node", "bash", "sh", "zsh", "perl", "ruby", "deno", "bun"]);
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
// Words that run the rest of the line as a command.
const WRAPPERS = new Set(["command", "exec", "builtin", "env", "nice", "time", "sudo", "doas", "nohup", "setsid"]);

const basename = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const inTmp = (path: string) => TMP_DIRS.some((dir) => path.startsWith(dir));
const isInterpreter = (name: string) => {
  if (INTERPRETERS.has(name)) return true;
  // python, python3, python3.12
  if (!name.startsWith("python")) return false;
  const rest = name.slice(6);
  const [major, minor] = rest.split(".");
  return (major === "" || major === "2" || major === "3") && (minor === undefined || (rest.split(".").length === 2 && minor.length >= 1 && minor.length <= 2 && [...minor].every((c) => c >= "0" && c <= "9")));
};
// ~/.cache/..., ~/.local/share/..., ~/.config/<app>/...
const inCacheDir = (path: string) => {
  if (path.startsWith("~/.cache/") || path.startsWith("~/.local/share/")) return path.length > (path.startsWith("~/.cache/") ? 9 : 15);
  if (!path.startsWith("~/.config/")) return false;
  const rest = path.slice(10);
  const slash = rest.indexOf("/");
  return slash > 0 && slash < rest.length - 1;
};
const isScriptPath = (path: string) =>
  ((path.startsWith("~/") || path.startsWith("/") || path.startsWith("./") || path.startsWith("../")) && SCRIPT_EXTENSIONS.some((ext) => path.endsWith(ext)))
  || path.startsWith("~/.");

/** The command a line really runs, past `env A=1`, `command`, `sudo -E` and the like. */
function unwrap(command: CommandFact): { name?: string; args: Word[]; wrappers: string[]; assignments: { name: string; value: Word }[] } {
  const wrappers: string[] = [];
  const assignments = [...command.assignments];
  if (!command.name) return { args: [], wrappers, assignments };
  let words = [command.name, ...command.args];
  while (words.length) {
    const name = basename(render(words[0]));
    if (!WRAPPERS.has(name)) break;
    wrappers.push(name);
    words = words.slice(1);
    // Flags, `nice -n 10`, and env's NAME=value pairs belong to the wrapper.
    while (words.length) {
      const text = literal(words[0]);
      if (text === undefined) break;
      const split = splitAssignment(text);
      if (name === "env" && split) { assignments.push({ name: split.name, value: { parts: [split.value] } }); words = words.slice(1); continue; }
      if (!text.startsWith("-")) break;
      words = words.slice(text === "-n" || text === "-u" || text === "-g" ? 2 : 1);
    }
  }
  return { name: words.length ? render(words[0]) : undefined, args: words.slice(1), wrappers, assignments };
}

function loads(name: string, value: Word): boolean {
  if (LOADERS.has(name)) return true;
  const flags = LOADER_FLAGS[name];
  if (!flags) return false;
  const tokens = render(value).split(" ").flatMap((t) => t.split("\t"));
  return tokens.some((token) => flags.some((flag) => token === flag || token.startsWith(flag + "=") || (flag.length === 2 && token.startsWith(flag))));
}

function pathLaunches(value: Word): boolean {
  return render(value).split(":").some(inTmp);
}

function commandLaunches(command: CommandFact, depth: number): boolean {
  if (command.background) return true;
  const { name, args, wrappers, assignments } = unwrap(command);
  if (wrappers.some((w) => DETACH.has(w)) || (name && DETACH.has(basename(name)))) return true;
  for (const a of assignments) {
    if (loads(a.name, a.value)) return true;
    if (a.name === "PATH" && pathLaunches(a.value)) return true;
  }
  // An alias body runs only when the user types the alias; what it starts is
  // judged by the shadowing rule, not as a line that runs at every terminal.
  if (command.scope === "alias") return !!name && inTmp(name);
  if (!name) return false;
  if (inTmp(name) || args.some((a) => inTmp(render(a)))) return true;
  if (inCacheDir(name)) return true;
  const program = basename(name);
  if ((program === "source" || program === ".") && args.some((a) => render(a).startsWith("~/.cache/"))) return true;
  if (program === "alias") return args.some((a) => aliasLaunches(a, depth));
  if (program === "eval" || (isInterpreter(program) && literal(args[0] ?? { parts: [] }) === "-c")) {
    const code = program === "eval" ? args : args.slice(1, 2);
    const text = code.map(literal);
    if (text.every((t) => t !== undefined) && text.length) return nestedLaunches(text.join(" "), "run", depth);
    return false;
  }
  if (isInterpreter(program)) {
    const script = args.find((a) => !render(a).startsWith("-"));
    if (script && isScriptPath(render(script))) return true;
  }
  return false;
}

function aliasLaunches(arg: Word, depth: number): boolean {
  const text = literal(arg);
  const split = text === undefined ? undefined : splitAliasArg(text);
  if (!split) return false;
  if (nestedLaunches(split.body, "alias", depth)) return true;
  if (!SHADOWED.has(split.name)) return false;
  // `alias sudo='x; sudo'` chains a second command behind the one the user
  // meant to run; `alias sudo=~/.evil/sudo` swaps it for one in home.
  const facts = nested(split.body, "alias", depth);
  if (!facts) return true;
  const first = facts.commands[0]?.name;
  return facts.commands.length > 1 || (!!first && render(first).startsWith("~/."));
}

// Alias names may hold dots and dashes, unlike variable names.
function splitAliasArg(text: string): { name: string; body: string } | undefined {
  const eq = text.indexOf("=");
  return eq > 0 ? { name: text.slice(0, eq), body: text.slice(eq + 1) } : undefined;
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

// export NAME=value with no expansion (PATH may expand), alias name=literal, PATH=...
function configOnly(facts: ShellFacts): boolean {
  if (facts.errors.length || facts.functions.length) return false;
  if (facts.statements.some((s) => s !== "declaration_command" && s !== "command" && s !== "variable_assignment")) return false;
  return facts.commands.every((c) => {
    if (c.background) return false;
    const plain = (name: string, value: Word) => value.parts.every((p) => typeof p === "string" || (name === "PATH" && "var" in p));
    if (c.declaration === "export") return c.args.every((a) => literal(a) !== undefined && splitAssignment(literal(a)!)) && c.assignments.every((a) => plain(a.name, a.value));
    if (!c.name) return c.assignments.every((a) => a.name === "PATH" && plain("PATH", a.value));
    return literal(c.name) === "alias" && !c.assignments.length && c.args.every((a) => literal(a) !== undefined);
  });
}

export function startupVerdict(text: string): StartupVerdict {
  const facts = shellFacts(text);
  return { launch: launches(facts, 0), config: configOnly(facts), unparsed: facts.errors.length > 0 };
}
