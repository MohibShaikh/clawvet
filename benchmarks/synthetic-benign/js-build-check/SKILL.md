---
name: js-build-check
description: Build the project and report the size of each output bundle.
---

# Build check

Run `node scripts/build-check.js`. It runs the project's build script and then
lists every file in `dist/` with its size in kilobytes, largest first.
