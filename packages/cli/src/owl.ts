import chalk from "chalk";

// One character per pixel, two rows of pixels per line of text.
const OWL = [
  "BB.......BB",
  "BBBBBBBBBBB",
  "BWWWBBBWWWB",
  "BWKWBYBWKWB",
  "BWWWYYYWWWB",
  "BBBBBYBBBBB",
  "BBLBLBLBLBB",
  "BLBLBLBLBLB",
  "BBBBBBBBBBB",
  ".Y.Y...Y.Y.",
];
const COLORS: Record<string, [number, number, number]> = {
  B: [70, 110, 245],
  L: [150, 180, 255],
  W: [240, 240, 235],
  K: [24, 24, 27],
  Y: [255, 190, 30],
};

const STARTERS: [string, string][] = [
  ["clawvet <skill>     ", "check one skill"],
  ["clawvet audit", "check everything you have"],
  ["clawvet init", "check new skills automatically"],
  ["clawvet --help", "all commands"],
];

// Eyes closed, for the blink after landing.
const BLINK = OWL.map((row, y) => (y === 2 ? "BBBBBBBBBBB" : y === 3 ? "BKKKBYBKKKB" : y === 4 ? "BBBBYYYBBBB" : row));

// How many pixels of the owl are above the ground, and for how many ms: it
// comes up, jumps two pixels, lands and blinks. About 0.6 s in all.
const JUMP: [string[], number, number][] = [
  [OWL, 2, 45], [OWL, 5, 45], [OWL, 8, 45], [OWL, 11, 55], [OWL, 12, 80], [OWL, 11, 55], [OWL, 10, 150], [BLINK, 10, 90],
];

// Six lines: one of headroom for the jump, then the owl.
function owlLines(owl = OWL, above = OWL.length): string[] {
  const blank = ".".repeat(OWL[0].length);
  const rows = Array.from({ length: OWL.length + 2 }, (_, y) => owl[y - (OWL.length + 2 - above)] ?? blank);
  const lines: string[] = [];
  for (let y = 0; y < rows.length; y += 2) {
    lines.push([...rows[y]].map((pixel, x) => {
      const top = COLORS[pixel];
      const bottom = COLORS[rows[y + 1][x]];
      if (top && bottom) return chalk.rgb(...top).bgRgb(...bottom)("▀");
      return top ? chalk.rgb(...top)("▀") : bottom ? chalk.rgb(...bottom)("▄") : " ";
    }).join(""));
  }
  return lines;
}

function heading(version: string, owl: string[]): string[] {
  const text = [`${chalk.bold("ClawVet")} ${chalk.dim(`v${version}`)}`, "Checks AI agent skills before you install them"];
  return owl.length ? owl.map((line, i) => `  ${line}   ${text[i - 2] ?? ""}`.trimEnd()) : ["", ...text.map((line) => `  ${line}`)];
}

// The owl is drawn with colour alone, so without colour or room there is only the text.
const canDraw = (columns: number) => chalk.level > 0 && columns >= 64;

/** The start screen: `clawvet` alone, `clawvet --help`, and the top of `clawvet init`. Never a scan. */
export function welcome(version: string, { starters = false, columns = 80 } = {}): string {
  const lines = heading(version, canDraw(columns) ? owlLines() : []);
  if (starters) lines.push("", ...STARTERS.map(([command, does]) => `  ${command.padEnd(22)}${chalk.dim(does)}`));
  return `${lines.join("\n")}\n`;
}

/** The same screen, with the owl jumping up once first. */
export async function playWelcome(version: string, options: { starters?: boolean } = {}, out: NodeJS.WriteStream = process.stdout): Promise<void> {
  const columns = out.columns ?? 80;
  if (canDraw(columns) && !process.env.CI) {
    for (const [owl, above, ms] of JUMP) {
      const lines = heading(version, owlLines(owl, above));
      out.write(`${lines.map((line) => `${line}\x1b[K`).join("\n")}\n`);
      await new Promise((resolve) => setTimeout(resolve, ms));
      out.write(`\x1b[${lines.length}A`);
    }
  }
  out.write(`${welcome(version, { ...options, columns })}\n`);
}
