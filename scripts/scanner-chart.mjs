// Draws the README's scanner comparisons: docs/scanners-*.svg, docs/scanners-ai-*.svg and docs/speed-*.svg.
// Run: node scripts/scanner-chart.mjs
import { writeFileSync } from "node:fs";

// ours: the blue of the ClawVet owl.
const THEMES = {
  light: { ink: "#111111", soft: "#5c5c5c", bar: "#b4b4b4", ours: "#466ef5" },
  dark: { ink: "#f2f2f2", soft: "#a3a3a3", bar: "#5a5a5a", ours: "#466ef5" },
};
const LEFT = [146, 470]; // where each panel starts
const TOP = 30;
const STEP = 27;
const BAR = 18;

// px: length of the bar for a value of 1.
const seconds = (v) => `${v < 1 ? v.toFixed(2) : v < 10 ? v.toFixed(1) : v.toFixed(0)} s`;
const percent = (v) => `${v.toFixed(1)}%`;
const percent0 = (v) => `${v}%`;

function draw(file, panels, rows) {
  for (const [theme, c] of Object.entries(THEMES)) {
    const out = [];
    const text = (x, y, size, fill, body, bold) =>
      out.push(`<text x="${x}" y="${y}" font-size="${size}" fill="${fill}"${bold ? ' font-weight="600"' : ""}>${body}</text>`);
    panels.forEach((p, k) => {
      text(LEFT[k], 12, 15, c.ink, p.title, true);
      text(LEFT[k] + p.hintX, 12, 12, c.soft, p.hint);
    });
    rows.forEach(([name, ...values], i) => {
      const y = TOP + i * STEP;
      const ours = name === "ClawVet";
      const ink = ours ? c.ink : c.soft;
      text(0, y + 13.5, 13, ink, name, ours);
      values.forEach((value, k) => {
        const w = +Math.max(4, value * panels[k].px).toFixed(1);
        const flat = +(w - 3).toFixed(1);
        out.push(`<path fill="${ours ? c.ours : c.bar}" d="M${LEFT[k]},${y}h${flat}a3,3 0 0 1 3,3v${BAR - 6}a3,3 0 0 1 -3,3h-${flat}z"/>`);
        text(+(LEFT[k] + w + 7).toFixed(1), y + 13.5, 13, ink, panels[k].label(value), ours);
      });
    });
    const height = TOP + rows.length * STEP - (STEP - BAR) + 2;
    writeFileSync(
      new URL(`../docs/${file}-${theme}.svg`, import.meta.url),
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 ${height}" font-family="-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif">${out.join("")}</svg>\n`,
    );
  }
}

// Malicious and safe skills stopped, in %, sorted by the gap between the two.
draw("scanners", [
  { title: "Malicious skills stopped", hint: "longer is better", hintX: 185, px: 3, label: percent },
  { title: "False positives", hint: "shorter is better", hintX: 119, px: 3, label: percent },
], [
  ["SkillScan-Security", 76.8, 78.5],
  ["ClawVet", 54.7, 11.6],
  ["skill-security-scan", 50.8, 39.8],
  ["SkillFortify", 47.3, 45.3],
  ["NVIDIA SkillSpector", 45.6, 16.4],
  ["SkillGuard", 39.9, 17.7],
  ["Cisco Skill Scanner", 35.0, 4.8],
  ["yimiller/skillscan", 30.5, 14.8],
].sort((a, b) => b[1] - b[2] - (a[1] - a[2])));

// Seconds for a folder of 200 skills (mean of 2) and for one skill (median of 60), sorted by the first.
draw("speed", [
  { title: "200 skills", hint: "shorter is better", hintX: 82, px: 0.55, label: seconds },
  { title: "One skill", hint: "shorter is better", hintX: 75, px: 17, label: seconds },
], [
  ["ClawVet", 9.6, 0.3],
  ["SkillFortify", 11.8, 0.28],
  ["skill-security-scan", 12.3, 0.17],
  ["NVIDIA SkillSpector", 117.8, 7.53],
  ["SkillGuard", 117.9, 0.35],
  ["Cisco Skill Scanner", 142.9, 13.71],
  ["yimiller/skillscan", 250.0, 0.47],
  ["SkillScan-Security", 429.9, 1.81],
]);

// The same, with each scanner's AI mode on and the same model, on 200 of the skills.
draw("scanners-ai", [
  { title: "Malicious skills stopped", hint: "longer is better", hintX: 185, px: 2.6, label: percent0 },
  { title: "False positives", hint: "shorter is better", hintX: 119, px: 2.6, label: percent0 },
], [
  ["ClawVet", 95, 14],
  ["NVIDIA SkillSpector", 83, 15],
  ["Cisco Skill Scanner", 63, 4],
]);
