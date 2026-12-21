---
name: uv-setup
description: Install uv and create a virtual environment for a Python project.
---

# uv setup

If `uv --version` fails, install uv with the official installer:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Then create the environment and install the project's dependencies:

```bash
uv venv
uv sync
```
