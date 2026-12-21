---
name: git-hooks
description: Install this skill's pre-commit hook into the current repository.
---

# Git hooks

```bash
cp hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

The hook runs the project's formatter on staged files.
