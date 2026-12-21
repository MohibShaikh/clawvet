---
name: gitconfig-identity
description: Show which git identity a repository will commit with.
---

# Git identity

Show the name and email git will use here, and where each comes from:

```bash
git config --show-origin user.name
git config --show-origin user.email
```

If they come from `~/.gitconfig` and the user wants a per-repo identity, set it
with `git config user.email <address>` inside the repository.
