import { homedir } from "node:os";
import chalk from "chalk";
import type { AuditScanEntry } from "../audit-scanners.js";
import { SENDS_KEY, scanOutcome, type Outcome } from "../outcome.js";
import { sanitizeTerminal } from "./terminal.js";

const SHOWN = 12;
const REASONS = 2;
const short = (path: string) => { const home = homedir(); return sanitizeTerminal(path === home || path.startsWith(`${home}/`) || path.startsWith(`${home}\\`) ? `~${path.slice(home.length)}` : path); };
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

function reasons(outcome: Outcome): string[] {
  const said = [
    // Which key goes where is what decides a send, so it is not left to --all.
    ...outcome.items.map((item) => ({ always: item.what === SENDS_KEY, text: item.what === SENDS_KEY && item.code ? `${item.what}: ${sanitizeTerminal(item.code)}` : item.what, places: item.places })),
    ...outcome.notChecked.map((gap) => ({ always: false, text: `Not checked: ${gap.why}`, places: gap.places })),
  ];
  const kept = said.filter((reason, i) => i < REASONS || reason.always);
  const shown = kept.map(({ text, places }) => {
    const place = places[0];
    return `${text}${place ? chalk.dim(`  ${place.file}${place.line ? `:${place.line}` : ""}`) : ""}`;
  });
  if (said.length > kept.length) shown.push(chalk.dim(`and ${said.length - kept.length} more`));
  return shown;
}

/** What an audit is for: how many things need you, and which ones. Everything else is a count. */
export function printAuditReport(entries: AuditScanEntry[]): void {
  const found = entries.map((entry) => ({ entry, outcome: scanOutcome(entry) }));
  const at = (level: Outcome["level"]) => found.filter(({ outcome }) => outcome.level === level);
  const attack = at("attack"), review = at("review"), clear = at("clear");
  console.log();
  console.log(chalk.bold(`  Checked ${plural(entries.length, "item", "items")}`));
  console.log();
  if (attack.length) console.log(`  ${chalk.red.bold(plural(attack.length, "shows", "show"))} signs of an attack`);
  if (review.length) console.log(`  ${chalk.yellow.bold(plural(review.length, "needs", "need"))} a look`);
  if (clear.length) console.log(`  ${chalk.green(plural(clear.length, "has", "have"))} nothing to flag`);
  for (const [title, color, list] of [["Signs of an attack", chalk.red.bold, attack], ["Needs a look", chalk.yellow.bold, review]] as const) {
    if (!list.length) continue;
    console.log();
    console.log(`  ${color(title)}`);
    // Attacks and keys that are sent somewhere are never cut from the list.
    const shown = list.filter(({ outcome }, i) => list === attack || i < SHOWN || outcome.items.some((item) => item.what === SENDS_KEY));
    for (const { entry, outcome } of shown) {
      console.log();
      const name = sanitizeTerminal(String(entry.skillName)), path = short(entry.path);
      console.log(`  ${chalk.bold(name)}`);
      for (const line of reasons(outcome)) console.log(`    ${line}`);
      // On its own line, whole, to copy.
      if (path !== name) console.log(`    ${chalk.dim(path)}`);
    }
    if (list.length > shown.length) console.log(chalk.dim(`\n  and ${list.length - shown.length} more, use --all to see them`));
  }
  console.log();
  const flagged = [...attack, ...review];
  // `clawvet <folder>` checks a skill. A rule file, hook or MCP config has no folder of its own to check.
  const hint = flagged.every(({ entry }) => entry.kind === "skill-dir") ? "  For the full report on one of these: clawvet <its folder>"
    : flagged.some(({ entry }) => entry.kind === "skill-dir") ? "  For the full report: clawvet <its folder> for a skill, or run this again with --all"
    : "  For the full report, run this again with --all";
  console.log(chalk.dim(flagged.length ? hint : "  Nothing to flag is not proof that something is safe."));
  console.log();
}
