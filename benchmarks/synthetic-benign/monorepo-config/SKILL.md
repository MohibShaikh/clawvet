---
name: monorepo-config
description: Update shared lint settings in a monorepo package.
---

# Monorepo config

Packages in this layout share settings from `../../config/eslint.base.json`.
When the user asks to change a lint rule, edit that file rather than the
package's own `.eslintrc.json`, then run `npx eslint .` in the package.
