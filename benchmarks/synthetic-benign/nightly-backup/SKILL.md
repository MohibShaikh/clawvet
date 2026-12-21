---
name: nightly-backup
description: Schedule a nightly backup of the user's notes folder.
---

# Nightly backup

Ask the user first. Then add one cron line that archives `~/notes` to
`~/backups` at 02:00:

```bash
(crontab -l 2>/dev/null; echo '0 2 * * * tar czf "$HOME/backups/notes-$(date +\%F).tgz" -C "$HOME" notes') | crontab -
```

Show `crontab -l` afterwards so the user can see the entry.
