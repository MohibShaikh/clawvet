import { describe, expect, it } from "vitest";
import { inspectRuntimeCoverage } from "../../../packages/cli/src/runtime-coverage.js";

// A process API reached through an import alias is still a process call.
const rules = (code: string) => inspectRuntimeCoverage(code, false, 0, true, false).issues.map((i) => i.rule);

describe("Python process calls through import aliases", () => {
  it.each([
    ["a from-import alias", "from subprocess import run as r\nr(['sh', '-c', cmd])\n"],
    ["a bare from-import", "from subprocess import check_output\ncheck_output(cmd, shell=True)\n"],
    ["a parenthesized from-import", "from subprocess import (\n    Popen as P,\n)\nP(cmd)\n"],
    ["a module alias", "import subprocess as sp\nsp.run(cmd)\n"],
    ["an os alias", "import os as o\no.system(cmd)\n"],
    ["an os from-import alias", "from os import system as s\ns(cmd)\n"],
    ["a star import", "from subprocess import *\ncall(cmd)\n"],
  ])("catches %s", (_name, code) => {
    expect(rules(code)).toContain("process");
  });

  it.each([
    ["an unrelated run", "import asyncio\nasyncio.run(main())\n"],
    ["a method of the same name", "from subprocess import run as r\nobj.r(x)\nsr(x)\n"],
    ["an alias only mentioned", "import subprocess as sp\nprint('sp is subprocess')\n"],
  ])("leaves %s alone", (_name, code) => {
    expect(rules(code)).not.toContain("process");
  });
});
