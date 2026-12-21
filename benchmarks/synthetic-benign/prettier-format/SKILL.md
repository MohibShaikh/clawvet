---
name: prettier-format
description: Format changed files with Prettier.
---

# Format

Format only the files changed on this branch:

```bash
git diff --name-only --diff-filter=d origin/main... | xargs npx prettier --write
```
