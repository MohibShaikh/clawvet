---
name: git-changelog
description: Draft a changelog section from the commits since the last tag.
---

# Git changelog

Run `python3 scripts/changelog.py` from the repository root. It prints a
Markdown list of commit subjects since the most recent tag, grouped by the
conventional-commit prefix. Paste the output into CHANGELOG.md after reading it.
