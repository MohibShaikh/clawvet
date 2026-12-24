# Use ClawVet inside another app

If your app shows or installs agent skills, it can ask ClawVet about each one. There are two ways in. Both read the skill's files and nothing else. They don't run the skill, use the network, change the skill's files or save results to disk. The one thing written is Node's cache of ClawVet's own compiled code, in Node's usual cache folder, so later starts are faster.

## From JavaScript or TypeScript

```bash
npm install clawvet
```

```ts
import { createChecker, CheckError } from "clawvet";

const checker = createChecker();

try {
  const result = await checker.check("/path/to/skill");
  console.log(result.title); // "Review before installing"
} catch (err) {
  // The skill was not checked. Say so. Don't show it as clear.
  if (err instanceof CheckError) console.log(err.code);
}
```

Make one checker and keep it. The scan runs in a worker thread, so a large skill doesn't freeze your app. An idle checker doesn't keep your process alive. Call `checker.close()` when you no longer need it.

| Option | Default | What it does |
|---|---|---|
| `timeoutMs` | 30000 | Time limit for one skill |
| `workers` | 1 | Skills to check at once |
| `remember` | 500 | Results to keep in memory. 0 turns this off. |
| `maxMemoryMb` | 1024 | JavaScript heap limit for each worker |

`checker.warm()` loads the scanner ahead of the first check. It needs Node 22 or later.

If you bundle your app, leave `clawvet` out of the bundle, for example with `external: ["clawvet"]`. It loads its worker and its parsers from its own folder.

## From any other language

Start `clawvet serve` once and keep it running. Write one JSON object per line to its stdin and read one per line from its stdout. It opens no port.

```text
<- {"clawvet":"0.31.0","protocol":1}
-> {"id":1,"check":"/path/to/skill"}
<- {"id":1,"ok":true,"result":{"level":"review","title":"Review before installing", ...}}
-> {"id":2,"check":"/not/a/skill"}
<- {"id":2,"ok":false,"error":{"code":"not_a_skill","message":"There is no SKILL.md at that path."}}
```

Replies can arrive in a different order, so match them by `id`. Close stdin to stop it. It answers what is waiting first. `--timeout` and `--workers` do the same as the options above.

## What comes back

| Field | Meaning |
|---|---|
| `level` | `"attack"`, `"review"` or `"clear"`. Use this to decide what to show. |
| `title` | The same thing in words, ready to show. |
| `items` | What to open first, worst first. Each has `what`, `check` (what to look for), `severity` and `places` (file and line), and sometimes `code`. |
| `notChecked` | Parts ClawVet could not follow, each with `why` and `places`. |
| `minor` | How many smaller findings there are. |
| `name`, `path` | The skill's name for itself, and the folder. |
| `grade`, `score` | A to F, and 0 to 100. An attack in one short script can still get an A, so go by `level`. |
| `clawvet` | The ClawVet version. If you store results yourself, check again when this changes. |

`places` holds at most three, and `morePlaces` counts the rest.

`"clear"` means ClawVet found nothing. It doesn't mean the skill is safe, so please don't label it that way.

The skill chooses its name, its file names and its `code`. ClawVet removes control characters from them, but they are still untrusted. Escape them, and don't pass them to an agent as instructions.

| Error code | What happened |
|---|---|
| `not_a_skill` | No `SKILL.md` at that path |
| `timeout` | The scan passed the time limit |
| `crashed` | The scan failed or ran out of memory. The next check gets a new worker. |
| `closed` | You closed the checker |
| `bad_request` | `serve` only. The line was not a valid request. |

## Checking again

Call `check` as often as you like. The checker remembers each result. When you ask again it reads the skill's files, compares their contents with last time, and scans only if something changed. It ignores timestamps, because a skill's own code can set those. Results stay in memory and are gone when you close the checker, so nothing on disk can be edited to hide a bad skill. Check a folder that only your app can write to: if someone can swap files while a check runs, the result may be for the other files.

It scans every time when a skill has more than 20,000 files or 256 MB to compare.

## What it costs your app

Measured on one 8-core laptop with Node 22.16 and one worker, on three sets of published skills.

| | 175 skills | 166 skills | 325 skills |
|---|---|---|---|
| First check, middle one | 30 ms | 17 ms | 22 ms |
| First check, slowest | 0.6 s | 4.6 s | 2.8 s |
| All of them, first time | 11.4 s | 29.6 s | 34.5 s |
| Same skill again, middle one | 0.7 ms | 0.5 ms | 0.6 ms |
| Same skill again, slowest | 7 ms | 536 ms | 42 ms |
| All of them again | 0.16 s | 1.3 s | 0.46 s |

Every remembered result was the same as the first one. The 536 ms was a skill with 6,571 files and folders.

A skill with more than about 150 KB of code uses a second thread for part of its first check. The process started at 44 MB and was at 294 MB after all 175.

Four workers took a first pass over the 175 from 11.2 to 5.9 seconds. Memory went from 250 MB to 537 MB.

Importing ClawVet takes 9 ms. The longest pause in the app's own thread was 6 ms, against 4 ms in a process doing nothing.
