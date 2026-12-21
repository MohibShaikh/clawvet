---
name: make-targets
description: List and run the project's make targets.
---

# Make targets

List the targets with `make help` if the Makefile has one, otherwise with:

```bash
grep -E '^[a-zA-Z_-]+:' Makefile | cut -d: -f1 | sort -u
```

Run the one the user picks, for example `make test`.
