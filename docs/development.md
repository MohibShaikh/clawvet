# How ClawVet works and how to build it

## How a scan works

Seven passes turn a skill and its bundled scripts into permissions, findings, and a 0-100 risk score. Passes 1-6 are static, offline, and free; Pass 7 (`--semantic`) and `--osv` are opt-in.

| Pass | Module | What it checks |
|---|---|---|
| 1 | `skill-parser`, `sources` | Frontmatter, CommonMark code fences per bundled file, and executable/shebang files |
| 2 | `static-analysis` | Regex rules for RCE, reverse shells, credential theft, OAST canaries, miners, obfuscation, and exfiltration |
| 3 | `dataflow` | Tree-sitter AST taint analysis for Python, JavaScript/TypeScript, and shell (never executed): credential or multi-secret exfil, decoded/remote execution, persistence writes, ransomware loops |
| 4 | `metadata-validator` | Undeclared binaries/env vars, missing descriptions, invalid semver (hygiene only, zero score weight) |
| 5 | `dependency-checker`, `manifests` | `npx -y`, global installs, and pinned dependencies for `--osv` |
| 6 | `typosquat-detector` | Levenshtein distance against popular ClawHub skills |
| 7 | `semantic` | Opt-in (`--semantic`) LLM judge weighing static evidence and coverage gaps |

**Scoring:** findings are weighted by severity and confidence (critical 30, high 15, medium 7, low 3) with geometric repeat decay for identical non-obfuscation matches (converging at 1.33x). A context pass downweights dual-use capabilities when no exfiltration or remote-exec sink exists, promotes credential-read + outbound-send pairs and install-me envelopes, and pins disqualifying indicators (such as known C2 IPs) to grade F.

## Packages and development

npm shows `packages/cli/README.md`, a copy of the main README. After editing `README.md`, run `cp README.md packages/cli/README.md`. A test fails if they differ.

The published npm package `clawvet` contains only `packages/cli` and `packages/shared`, with zero database, Redis, or OAuth dependencies.

| Package | Published | Description |
|---|---|---|
| `packages/cli` | Yes (`npm install -g clawvet`) | Stateless CLI scanner, multi-agent audit, `clawvet init`, and OpenClaw install gate |
| `packages/shared` | Yes (`@clawvet/shared`) | Scanner engine, AST dataflow, capability extractor, patterns |
| `web-demo` | Static site (optional) | Zero-backend browser playground (`@clawvet/shared` + WebAssembly Tree-sitter) |
| `apps/api` | No (optional self-hosted) | Fastify REST API + BullMQ worker (Postgres, Redis, GitHub OAuth) |
| `apps/web` | No (optional self-hosted) | Next.js 14 dashboard |

```bash
npm install
npx turbo test --filter=@clawvet/shared --filter=@clawvet/api
```

<details>
<summary>Optional self-hosted API / web dashboard &amp; API endpoints</summary>

```bash
docker-compose up -d
cd apps/api && npm run db:push && npm run dev
cd apps/web && npm run dev
```

Copy `.env.example` to `.env` (`DATABASE_URL`, `REDIS_URL`, `ANTHROPIC_API_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`).

```text
POST   /api/v1/scans          # Submit skill content for scanning
GET    /api/v1/scans/:id      # Get scan result
GET    /api/v1/scans          # List scans (paginated)
GET    /api/v1/stats          # Public stats
POST   /api/v1/webhooks       # Register webhook
DELETE /api/v1/webhooks/:id   # Remove webhook
GET    /api/v1/auth/github    # GitHub OAuth flow
```

</details>
