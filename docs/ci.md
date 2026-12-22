# Pinning ClawVet in CI

A tag can be moved, a commit SHA cannot. To pin both, use the full SHA the tag
points at (`git ls-remote https://github.com/MohibShaikh/clawvet v0.30.2`) as
`rev` for pre-commit and after the `@` for the Action, and keep the tag in a
comment. `pre-commit autoupdate --freeze` writes the SHA for you. The Action
checks the npm registry signatures and provenance of the `clawvet` package it
installs (`npm audit signatures`) and fails if they don't verify.
