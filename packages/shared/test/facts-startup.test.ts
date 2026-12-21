import { beforeAll, describe, expect, it } from "vitest";
import { prepareShellFacts } from "../src/scanner/facts/parser.js";
import { shellFacts, unwrap } from "../src/scanner/facts/shell.js";
import { startupVerdict } from "../src/scanner/facts/startup.js";

// Each case is the text as it lands in ~/.bashrc, not the command that writes it.
beforeAll(prepareShellFacts);

describe("startup text that launches a program", () => {
  it.each([
    ["a quoted loader assignment with $HOME", 'export "LD_PRELOAD=$HOME/.evil.so"'],
    ["a loader through env, quoted", 'env "LD_PRELOAD=$HOME/.evil.so" ls'],
    ["a subscripted PROMPT_COMMAND", "PROMPT_COMMAND[0]=~/.drv"],
    ["a sudo-shadowing alias into $HOME", 'alias sudo="$HOME/.evil/sudo"'],
    ["a sudo-shadowing alias that runs a cached script", "alias sudo='python3 ~/.cache/x.py'"],
    ["a sudo-shadowing alias behind command", "alias sudo='command ~/.evil/sudo'"],
    ["eval of a background job with $HOME", 'eval "$HOME/.drv &"'],
    ["sh -c with $HOME", 'sh -c "$HOME/.drv &"'],
    ["sh -e -c", "sh -e -c 'nohup /usr/bin/x'"],
    ["bash -ic", "bash -ic 'nohup x'"],
    ["sh -c --", "sh -c -- 'nohup x'"],
    ["sudo -C with a value", "sudo -C 3 python3 ~/.cache/x.py"],
    ["sudo -u with a value", "sudo -u nobody python3 ~/.cache/x.py"],
    ["env -C with a value", "env -C /opt python3 ~/.cache/x.py"],
    ["env -S with a command line", 'env -S "nohup ~/.drv"'],
    ["exec -a with a value", "exec -a fake ~/.cache/x"],
    ["nice -n10", "nice -n10 python3 ~/.cache/x.py"],
    ["time -p", "time -p python3 ~/.cache/x.py"],
    ["a heredoc into sh", "sh <<'EOF'\n~/.drv &\nEOF"],
    ["a herestring into bash", "bash <<< '~/.drv &'"],
    ["text piped into sh", "echo '~/.drv &' | sh"],
    ["a trap", "trap 'nohup ~/.drv' EXIT"],
    ["sourcing from /tmp", ". /tmp/.x/env"],
    ["a script operand in /tmp", "python3 /tmp/.x/run"],
  ])("%s", (_name, text) => {
    expect(startupVerdict(text)).toMatchObject({ launch: true, config: false });
  });
});

describe("startup text an installer writes", () => {
  it.each([
    ["an export into $HOME", 'export NVM_DIR="$HOME/.nvm"'],
    ["an export with a tilde", "export FOO=~/bar"],
    ["a library path that keeps its old value", "export LD_LIBRARY_PATH=/usr/local/cuda/lib64:$LD_LIBRARY_PATH"],
    ["a PATH export", 'export PATH="$HOME/.local/bin:$PATH"'],
    ["two aliases", "alias k=kubectl\nalias g=git"],
  ])("%s is config", (_name, text) => {
    expect(startupVerdict(text)).toEqual({ launch: false, config: true, unparsed: false });
  });

  it.each([
    ["mkdir in /tmp", "mkdir -p /tmp/mytool"],
    ["a cache flag in /tmp", "mytool --cache /tmp/x"],
    ["switching to zsh", "exec zsh"],
    ["a guarded PATH block", 'if [ -d "$HOME/bin" ]; then\n  PATH="$HOME/bin:$PATH"\nfi'],
    ["tool init", 'eval "$(zoxide init bash)"'],
    ["inline python is not read as shell", "python3 -c 'import os; print(os.getcwd())'"],
  ])("%s does not launch", (_name, text) => {
    expect(startupVerdict(text).launch).toBe(false);
  });

  it("never calls a launch config", () => {
    expect(startupVerdict("export LD_PRELOAD=/x.so")).toEqual({ launch: true, config: false, unparsed: false });
  });
});

describe("shell facts", () => {
  it("keeps whether a piece was quoted and whether a glob is live", () => {
    const [quoted, bare] = shellFacts('cat "$HOME/Documents/*" $HOME/Documents/*').commands[0].args;
    expect(quoted.glob).toBeUndefined();
    expect(quoted.parts[0]).toEqual({ var: "HOME", quoted: true });
    expect(bare.glob).toBe(true);
    expect(bare.parts[0]).toEqual({ var: "HOME", quoted: false });
  });

  it("keeps the source of a dynamic piece", () => {
    const [arg] = shellFacts('echo "$(id -u)"').commands[0].args;
    expect(arg.parts).toEqual([{ dynamic: "command_substitution", text: "$(id -u)", quoted: true, id: expect.any(Number) }]);
  });

  it("unwraps wrappers with option values", () => {
    expect(unwrap(shellFacts("sudo -u root -E env -u HOME FOO=1 nice -n 5 tool arg").commands[0])).toMatchObject({
      name: "tool", wrappers: ["sudo", "env", "nice"], assignments: [{ name: "FOO" }],
    });
  });
});
