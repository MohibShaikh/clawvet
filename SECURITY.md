# Security Policy

## Reporting a vulnerability

If you find a security issue in ClawVet, please report it privately rather than
opening a public issue:

- Use GitHub's **Private Vulnerability Reporting** on this repository
  (Security → Report a vulnerability), or
- Email **mohibuddin9@gmail.com** with details and reproduction steps.

Please include the affected version, a description of the issue, and a
proof-of-concept if you have one. I aim to acknowledge reports within a few
days and will keep you updated on a fix.

Please give a reasonable window to release a fix before any public disclosure.

## Supported versions

Security fixes are applied to the latest published `clawvet` release on npm.
Please upgrade to the newest version before reporting.

## Privacy

The `clawvet` CLI contains no telemetry or phone-home code. It sends nothing
unless you ask it to: `--semantic` sends the skill to the LLM provider you
configure, `--osv` sends pinned dependency names and versions to OSV.dev, and
`scan --remote` fetches from GitHub or ClawHub.
