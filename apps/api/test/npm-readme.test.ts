import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";

const root = join(import.meta.dirname, "../../..");
const read = (path: string) => readFileSync(join(root, path), "utf8");

// npm publishes packages/cli/README.md. After editing README.md, copy it there.
it("npm shows the same README as GitHub, with links that work on both", () => {
  expect(read("packages/cli/README.md")).toBe(read("README.md"));
  const targets = read("README.md").split("](").slice(1).map((part) => part.slice(0, part.indexOf(")")));
  expect(targets.filter((url) => !url.startsWith("https://"))).toEqual([]);
});
