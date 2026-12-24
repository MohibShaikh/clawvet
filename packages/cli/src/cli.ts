import { Command, type CommanderError, InvalidArgumentError, Option } from "commander";
import { execFile } from "node:child_process";
import { FEEDBACK_URL, FEEDBACK_DISPLAY_URL } from "./feedback.js";
import { EXIT_ERROR } from "./exit-codes.js";
import { withCommand } from "./bare-target.js";
import { playWelcome, welcome } from "./owl.js";

// Open a URL in the user's browser without going through a shell. Using
// execFile (not exec) means the URL is passed as an argument, never
// interpolated into a command string a shell would parse — no shell-exec
// surface even though the URL here is a constant.
function openUrl(url: string): void {
  const child =
    process.platform === "win32"
      ? execFile("cmd", ["/c", "start", "", url])
      : process.platform === "darwin"
        ? execFile("open", [url])
        : execFile("xdg-open", [url]);
  // Opening a browser is best-effort — never crash the CLI if the opener is
  // missing (e.g. a headless Linux box without xdg-open).
  child.on("error", () => {});
}

// The blocking line only means something inside 0-100. Rejecting the range at
// parse time beats silently installing a config that can never block.
function parseBlockAt(value: string): number {
  const score = Number(value);
  if (!Number.isInteger(score) || score < 0 || score > 100) {
    throw new InvalidArgumentError("--block-at must be an integer from 0 to 100");
  }
  return score;
}

function parseRuns(value: string): number {
  const runs = Number(value);
  if (!Number.isInteger(runs) || runs < 1 || runs > 5) throw new InvalidArgumentError("--semantic-runs must be an integer from 1 to 5");
  return runs;
}

function parseMs(value: string): number {
  const ms = Number(value);
  if (!Number.isInteger(ms) || ms < 100 || ms > 600_000) throw new InvalidArgumentError("--semantic-timeout must be milliseconds from 100 to 600000");
  return ms;
}

function parseOnError(value: string): "warn" | "ignore" {
  if (value !== "warn" && value !== "ignore") throw new InvalidArgumentError("--semantic-on-error must be warn or ignore");
  return value;
}

// A scan that never ran exits 2, so a caller can tell it from a scan that
// ran and failed (1). Bad arguments count: nothing was scanned.
function scanUsageError(err: CommanderError): never {
  process.exit(err.exitCode === 0 ? 0 : EXIT_ERROR);
}

function scanCrashed(err: unknown): void {
  console.error(`clawvet scan failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = EXIT_ERROR;
}

/** The options most people use first in a command's help, and the rest under a heading. */
function mainOptions(command: Command, names: string[]): void {
  const rest = command.options.filter((option) => !option.hidden && !names.includes(option.long ?? ""));
  for (const option of rest) option.hideHelp();
  const width = Math.max(...rest.map((option) => option.flags.length)) + 2;
  command.addHelpText("after", () => `\nAdvanced options:\n${rest.map((option) => `  ${option.flags.padEnd(width)}${option.description}`).join("\n")}`);
}

export function runCli(version: string): void {
  // Only for a person at a terminal. Piped, `clawvet` alone still prints the usage and exits 1.
  if (process.argv.length <= 2 && process.stdout.isTTY) {
    void playWelcome(version, { starters: true });
    return;
  }

  const program = new Command();

  program
    .name("clawvet")
    .description("Checks AI agent skills before you install them")
    .usage("<skill folder or web address>\n       clawvet <command> [options]")
    .version(version)
    .addHelpText("before", ({ error }) => (!error && process.stdout.isTTY ? welcome(version, { columns: process.stdout.columns }) : ""));

  program
    .command("init")
    .description("Check new skills automatically as your agents write them")
    .option("--dry-run", "Show planned config changes without writing files")
    .option("-y, --yes", "Apply detected config changes without interactive prompts")
    .option("--strict", "Set up the OpenClaw install gate with --strict coverage")
    .option("--semantic", "Set up the OpenClaw install gate with the --semantic LLM judge")
    // No default here: giving --block-at at all, even 76, asks for the gate.
    .option("--block-at <score>", "Risk score at or above which the gate blocks installs (default: 76)", parseBlockAt)
    .option("--fix-permissions", "Automatically run chmod go-w on group/world-writable paths for OpenClaw")
    .option("--openclaw-config <path>", "Explicit path to OpenClaw openclaw.json / config.json")
    .option("--claude-settings <path>", "Explicit path to Claude Code settings.json")
    .option("--codex-hooks <path>", "Explicit path to Codex hooks.json")
    .option("--cursor-hooks <path>", "Explicit path to Cursor hooks.json")
    .option("--skip-openclaw", "Do not modify OpenClaw configuration")
    .option("--skip-claude", "Do not modify Claude Code settings")
    .option("--skip-codex", "Do not modify Codex hooks")
    .option("--skip-cursor", "Do not modify Cursor hooks")
    .option("--install-gate", "Also stop risky installs, not only warn about them")
    .option("--no-audit", "Skip the immediate audit at the end of init")
    .action(async (opts) => {
      const { initCommand } = await import("./commands/init.js");
      if (process.stdout.isTTY) await playWelcome(version);
      await initCommand({
        dryRun: opts.dryRun,
        yes: opts.yes,
        strict: opts.strict,
        semantic: opts.semantic,
        blockAt: opts.blockAt,
        fixPermissions: opts.fixPermissions,
        openclawConfig: opts.openclawConfig,
        claudeSettings: opts.claudeSettings,
        codexHooks: opts.codexHooks,
        cursorHooks: opts.cursorHooks,
        skipOpenclaw: opts.skipOpenclaw,
        skipClaude: opts.skipClaude,
        installGate: opts.installGate,
        skipCodex: opts.skipCodex,
        skipCursor: opts.skipCursor,
        audit: opts.audit,
      });
    });

  program
    .command("claude-hook", { hidden: true })
    .description("Edit hook for Claude Code, Codex and Cursor: warns when a written/edited skill, rule, hook, or MCP config has security findings")
    .addOption(new Option("--agent <name>", "Which agent's hook payload is on stdin").choices(["claude", "codex", "cursor"]).default("claude"))
    .action(async (opts) => {
      const { claudeHookCommand } = await import("./commands/init.js");
      await claudeHookCommand({ agent: opts.agent });
    });

  program
    .command("pretool-hook", { hidden: true })
    .description("PreToolUse hook for Claude Code: judges a Write or Edit into a skill folder with the install gate before it lands")
    .addOption(new Option("--agent <name>", "Which agent's hook payload is on stdin").choices(["claude", "codex"]).default("claude"))
    .action(async (opts) => {
      const { preToolHookCommand } = await import("./commands/pretool.js");
      await preToolHookCommand({ agent: opts.agent });
    });

  program
    .command("scan")
    .description("Check one skill")
    .argument("<target>", "A skill folder or its SKILL.md. With --remote, a ClawHub name or GitHub URL")
    .addOption(new Option("--format <format>", "Output format").choices(["terminal", "json", "sarif"]).default("terminal"))
    .addOption(new Option("--fail-on <severity>", "For CI: exit 1 at this level. \"attack\" means only signs of an attack").choices(["attack", "critical", "high", "medium", "low"]))
    .option("--semantic", "Also ask an AI model, with your own key (ANTHROPIC_API_KEY, or CLAWVET_LLM_* for others). Catches far more")
    .option("--semantic-runs <n>", "Judge runs to majority-vote (1-5)", parseRuns)
    .option("--semantic-timeout <ms>", "Total judge deadline in milliseconds", parseMs)
    .option("--semantic-cache", "Cache judge verdicts by content under ~/.cache/clawvet")
    .option("--baseline <path>", "Accept findings recorded in a baseline file or directory (kept outside the skill)")
    .option("--write-baseline <file>", "Write a baseline accepting every current finding and coverage gap")
    .option("--reason <text>", "Why the findings in --write-baseline are accepted (required with it)")
    .option("--expires <iso>", "Expiry for --write-baseline entries, e.g. 2027-01-01T00:00:00Z")
    .option("--osv", "Look up pinned dependencies on OSV.dev (network)")
    .option("--osv-cache", "Cache OSV results under ~/.cache/clawvet")
    .option("--remote", "Download the skill from ClawHub or GitHub first, then check it")
    .option("--all", "Print every finding")
    .option("-q, --quiet", "Suppress all output, exit code only (0=pass, 1=fail, 2=could not scan)")
    .option("--strict", "Fail on every gap in inspection coverage, not only clear evidence")
    .option("--subscribe", "Open a prefilled GitHub issue to send feedback")
    .exitOverride(scanUsageError)
    .action(async (target, opts) => {
      if (opts.subscribe) {
        console.error(`Opening ${FEEDBACK_DISPLAY_URL} ...`);
        openUrl(FEEDBACK_URL);
      }
      const { scanCommand } = await import("./commands/scan.js");
      await scanCommand(target, {
        format: opts.format,
        failOn: opts.failOn,
        semantic: opts.semantic,
        semanticRuns: opts.semanticRuns,
        semanticTimeoutMs: opts.semanticTimeout,
        semanticCache: opts.semanticCache,
        baseline: opts.baseline,
        writeBaseline: opts.writeBaseline,
        reason: opts.reason,
        expires: opts.expires,
        osv: opts.osv,
        osvCache: opts.osvCache,
        remote: opts.remote,
        quiet: opts.quiet,
        strict: opts.strict,
        all: opts.all,
      }).catch(scanCrashed);
    });

  program
    .command("serve")
    .summary("Answer checks from another app, as JSON lines")
    .description("Stay running and answer checks from another app, as JSON lines on stdin and stdout")
    .option("--timeout <ms>", "Time limit for each skill in milliseconds", parseMs, 30_000)
    .option("--workers <n>", "Skills to check at once (1-5)", parseRuns, 1)
    .action(async (opts) => {
      const { serveCommand } = await import("./commands/serve.js");
      await serveCommand(version, { timeoutMs: opts.timeout, workers: opts.workers });
    });

  program
    .command("review")
    .summary("Write a review of a skill to approve later")
    .description("Review a staged skill and compare it with an earlier approval")
    .argument("<target>", "Skill directory or SKILL.md")
    .requiredOption("--output <file>", "Write a new JSON review outside the skill directory")
    .option("--baseline <file>", "Previous approval receipt to compare against")
    .option("--block-at <score>", "Approval blocking threshold", parseBlockAt, 76)
    .action(async (target, opts) => {
      const { reviewCommand } = await import("./commands/review.js");
      await reviewCommand(target, opts);
    });

  program
    .command("approve")
    .summary("Approve a skill you have reviewed")
    .description("Approve a reviewed skill after verifying that its files and analysis still match")
    .argument("<target>", "Skill directory or SKILL.md")
    .requiredOption("--review <file>", "JSON report you have reviewed")
    .requiredOption("--output <file>", "Write a new approval receipt outside the skill directory")
    .action(async (target, opts) => {
      const { approveCommand } = await import("./commands/review.js");
      await approveCommand(target, opts);
    });

  program
    .command("gate")
    .summary("Decide installs for OpenClaw")
    .alias("policy")
    .description("OpenClaw install-policy hook: staged install metadata on stdin, JSON verdict on stdout")
    .option("--block-at <score>", "Risk score at or above which to block the install", parseBlockAt, 76)
    .option("--approval <file>", "Require a matching operator-owned approval receipt")
    .option("--print-config", "Print a ready-to-paste OpenClaw installPolicy config with resolved paths")
    .option("--strict", "Block every gap in inspection coverage and ask about reviewable ones")
    .option("--semantic", "Add an LLM judge with your own key, read from the gateway's environment")
    .option("--semantic-runs <n>", "Judge runs to majority-vote (1-5)", parseRuns)
    .option("--semantic-timeout <ms>", "Judge deadline in milliseconds (default 8000)", parseMs)
    .option("--semantic-cache", "Cache judge verdicts by content under ~/.cache/clawvet")
    .option("--semantic-on-error <policy>", "When the judge is unavailable: warn (default) or ignore", parseOnError)
    .option("--baseline <path>", "Operator baseline file, or a directory of them, accepting known findings")
    .option("--osv", "Look up pinned dependencies on OSV.dev (network; off by default)")
    .option("--osv-cache", "Cache OSV results under ~/.cache/clawvet")
    .option("--no-update-check", "Do not compare an update with what the installed version was allowed to do")
    .action(async (opts) => {
      // `policy` was the name in 0.12.0. It collides with `openclaw policy`,
      // which lints workspace config rather than gating installs. Kept as an
      // alias so a config written against 0.12.0 keeps working; the notice goes
      // to stderr because stdout carries the JSON verdict the host parses.
      if (process.argv[2] === "policy") {
        process.stderr.write(
          "clawvet: 'policy' is deprecated, use 'gate'. Update args to [\"gate\"] in your installPolicy config.\n"
        );
      }
      const { gateCommand } = await import("./commands/gate.js");
      await gateCommand({
        blockAt: opts.blockAt, printConfig: opts.printConfig, approval: opts.approval, strict: opts.strict,
        semantic: opts.semantic, semanticRuns: opts.semanticRuns, semanticTimeoutMs: opts.semanticTimeout,
        semanticCache: opts.semanticCache, semanticOnError: opts.semanticOnError,
        baseline: opts.baseline, osv: opts.osv, osvCache: opts.osvCache, updateCheck: opts.updateCheck,
      });
    });

  program
    .command("audit")
    .description("Check every skill, rule, hook and plugin on this computer")
    .option("--all", "Print the full report for every item")
    .option("--dir <path>", "Check a folder of skills instead")
    .addOption(new Option("-s, --summary", "The default since the report became a summary; kept for scripts").hideHelp())
    .addOption(new Option("--ecosystem <name>", "Limit auto-discovery to one ecosystem").choices(["openclaw", "claude-code", "cursor", "codex", "windsurf", "gemini", "mcp"]))
    .addOption(new Option("--format <format>", "Output format").choices(["terminal", "json"]).default("terminal"))
    .addOption(new Option("--fail-on <severity>", "For CI: exit 1 at this level. \"attack\" means only signs of an attack").choices(["attack", "critical", "high", "medium", "low"]))
    .action(async (opts) => {
      const { auditCommand } = await import("./commands/audit.js");
      await auditCommand({
        dir: opts.dir,
        all: opts.all,
        ecosystem: opts.ecosystem,
        format: opts.format,
        failOn: opts.failOn,
      });
    });

  program
    .command("watch")
    .summary("Report changes to your skill files")
    .description("Monitor skill file changes and report risks (does not block installs)")
    .option("--threshold <score>", "Risk score threshold (default 50)", "50")
    .option("--dir <path>", "Custom skills directory to watch")
    .action(async (opts) => {
      const { watchCommand } = await import("./commands/watch.js");
      await watchCommand({ threshold: parseInt(opts.threshold, 10), dir: opts.dir });
    });

  program
    .command("badge")
    .summary("Make a badge for a skill's README")
    .description("Generate a trust badge for a skill's README")
    .argument("<target>", "Path to skill folder or SKILL.md file")
    .option("--md", "Output only the markdown snippet")
    .action(async (target, opts) => {
      const { badgeCommand } = await import("./commands/badge.js");
      await badgeCommand(target, { markdown: opts.md });
    });

  program
    .command("feedback")
    .summary("Send feedback on GitHub")
    .description("Open a prefilled GitHub issue to send feedback")
    .action(async () => {
      console.log(`Opening ${FEEDBACK_DISPLAY_URL} ...`);
      openUrl(FEEDBACK_URL);
    });

  const command = (name: string) => program.commands.find((c) => c.name() === name)!;
  mainOptions(command("scan"), ["--all", "--remote", "--semantic", "--fail-on", "--format"]);
  mainOptions(command("audit"), ["--all", "--dir", "--fail-on", "--format"]);
  mainOptions(command("init"), ["--dry-run", "--yes", "--install-gate"]);
  // Set apart so the four commands most people need are the ones they see.
  const everyday = ["scan", "audit", "init"];
  const advanced = program.commands.filter((command) => !everyday.includes(command.name()) && !(command as unknown as { _hidden?: boolean })._hidden);
  const base = program.createHelp();
  program.configureHelp({ visibleCommands: (command) => base.visibleCommands(command).filter((c) => command !== program || everyday.includes(c.name()) || c.name() === "help") });
  program.addHelpText("after", () => `\nFor teams, servers and other apps:\n${advanced.map((c) => `  ${c.name().padEnd(10)}${c.summary() || c.description()}`).join("\n")}\n`);

  program.showHelpAfterError("To check a skill: clawvet <its folder>. All commands: clawvet --help");
  const commands = new Set(["help", ...program.commands.flatMap((command) => [command.name(), ...command.aliases()])]);
  program.parse(withCommand(process.argv.slice(2), commands), { from: "user" });
}
