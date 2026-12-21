---
name: markdown-lint
description: Lint every Markdown file in the docs folder.
---

# Markdown lint

```bash
for f in docs/*.md; do
  npx markdownlint-cli2 "$f" || echo "needs fixes: $f"
done
```
