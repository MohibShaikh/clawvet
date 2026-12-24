# Use ClawVet in CI

GitHub Action:

```yaml
permissions:
  contents: read
  pull-requests: write     # only for comment-pr
  security-events: write   # only for upload-sarif

steps:
  - uses: actions/checkout@v4
  - uses: MohibShaikh/clawvet@v0.31.0
    with:
      path: skills/my-skill
      comment-pr: true
      upload-sarif: true
```

Pre-commit, in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/MohibShaikh/clawvet
    rev: v0.31.0
    hooks:
      - id: clawvet
        # args: [--fail-on, high]   # default is --fail-on attack
```

The build fails only on signs of an attack. Anything else worth a look shows up in the report and as a warning, and the build passes. Set `fail-on` to `critical`, `high`, `medium` or `low` to fail on any finding at that level, and on anything ClawVet could not check.

If your repository holds many skills, run `clawvet audit --dir skills --format json --fail-on attack`.

## Pin the version

A tag can be moved, a commit SHA cannot. To pin both, use the full SHA the tag
points at (`git ls-remote https://github.com/MohibShaikh/clawvet v0.31.0`) as
`rev` for pre-commit and after the `@` for the Action, and keep the tag in a
comment. `pre-commit autoupdate --freeze` writes the SHA for you. The Action
checks the npm registry signatures and provenance of the `clawvet` package it
installs (`npm audit signatures`) and fails if they don't verify.
