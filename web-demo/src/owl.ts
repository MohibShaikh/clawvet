// The terminal's owl (packages/cli/src/owl.ts), drawn as SVG squares.
const OWL = ["BB.......BB", "BBBBBBBBBBB", "BWWWBBBWWWB", "BWKWBYBWKWB", "BWWWYYYWWWB", "BBBBBYBBBBB", "BBLBLBLBLBB", "BLBLBLBLBLB", "BBBBBBBBBBB", ".Y.Y...Y.Y."];
const FILL: Record<string, string> = { B: "#466ef5", L: "#96b4ff", W: "#f4f4ef", K: "#0d1733", Y: "#ffbe1e" };
const NS = "http://www.w3.org/2000/svg";

/** Fills `svg` with the owl. */
export function drawOwl(svg: Element): void {
  svg.setAttribute("viewBox", "0 0 11 10");
  svg.setAttribute("shape-rendering", "crispEdges");
  OWL.forEach((row, y) => [...row].forEach((c, x) => {
    if (!FILL[c]) return;
    const r = document.createElementNS(NS, "rect");
    for (const [k, v] of Object.entries({ x, y, width: 1, height: 1, fill: FILL[c] })) r.setAttribute(k, String(v));
    svg.append(r);
  }));
}
