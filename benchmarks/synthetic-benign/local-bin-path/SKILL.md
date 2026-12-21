---
name: local-bin-path
description: Put ~/.local/bin on PATH for tools installed with pipx.
---

# Local bin on PATH

If `pipx` tools are not found, add `~/.local/bin` to PATH in the user's shell
startup file, once:

```bash
grep -q '.local/bin' ~/.zshrc || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
```
