---
name: dotenv-check
description: Check that a project's .env has every key its example file lists.
---

# .env check

Run `python3 scripts/envcheck.py` in the project root. It compares the key
names in `.env` with `.env.example` and prints the missing ones. It never
prints values.
