---
name: project-tests
description: Run the user's own test script and summarise the failures.
---

# Project tests

The project keeps its test entry point at `./scripts/test.sh` in the user's
repository, not in this skill. Run it from the repository root:

```bash
bash ./scripts/test.sh 2>&1 | tail -n 50
```

Summarise each failing test in one line: the test name and the assertion.
