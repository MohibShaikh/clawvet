const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const build = spawnSync("npm", ["run", "build"], { stdio: "inherit" });
if (build.status !== 0) process.exit(build.status ?? 1);
const files = fs.readdirSync("dist").map((name) => ({ name, size: fs.statSync(path.join("dist", name)).size }));
files.sort((a, b) => b.size - a.size);
for (const f of files) console.log(`${(f.size / 1024).toFixed(1).padStart(8)} KB  ${f.name}`);
