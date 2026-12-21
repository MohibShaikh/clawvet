---
name: ssh-hosts
description: List the hosts configured in the user's SSH config.
---

# SSH hosts

List the host aliases and where they point. Never print key files.

```bash
awk '/^Host /{host=$2} /HostName/{print host, $2}' ~/.ssh/config
```
