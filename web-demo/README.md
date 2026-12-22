# ClawVet Static Web Playground

Live at **[clawvet.vercel.app](https://clawvet.vercel.app/)**.

Zero-backend, 100% client-side ClawVet playground powered by `@clawvet/shared` and WebAssembly Tree-sitter AST dataflow. No database, no API server, and no data leaves the visitor's browser.

## Build locally

From the repository root (after `npm install`):

```bash
node web-demo/build.mjs
```

This emits a static bundle in `web-demo/dist/` (`index.html`, `style.css`, `app.js`, `fonts/`, `wasm/web-tree-sitter.wasm`, and `grammars/tree-sitter-*.wasm`).

Preview locally with any static file server (note: WASM requires HTTP, not `file://`):

```bash
npx serve web-demo/dist
```

## Deploy for $0

- **Vercel (recommended):** import the repository root in Vercel. The root [`vercel.json`](../vercel.json) automatically sets `npm ci`, `node web-demo/build.mjs`, `web-demo/dist`, and `application/wasm` headers (leave Root Directory as `.`).
- **Cloudflare Pages:** `npx wrangler pages deploy web-demo/dist --project-name clawvet`
- **GitHub Pages:** publish `web-demo/dist/` via `actions/upload-pages-artifact`

## What it scans

The playground scans one file's text with the same `@clawvet/shared` engine as the CLI. Type a ClawHub skill name (`clawvet`, or `owner/clawvet`) in the box at the top to fetch its published `SKILL.md` from ClawHub's catalog API, which allows browser reads (`Access-Control-Allow-Origin: *`).

Two differences from `clawvet scan`, both checked in CI by `apps/api/test/web-demo-parity.test.ts`:

- No bundle assembly. A browser page has no filesystem, so a dropped folder is refused and scripts that a `SKILL.md` references are not read. Use the CLI for multi-file bundles.
- No coverage pass. Score, grade and findings match the CLI, but the CLI can raise the recommendation for a pipe-to-shell, an `eval` on unresolved input, or a referenced file that is missing.

## Shareable skill links

Append `?url=<encoded-github-or-raw-url>` (or `?url=<clawhub-name>`) to auto-fetch and scan a public `SKILL.md` on page load:

```text
https://your-site.pages.dev/?url=https://github.com/owner/repo/blob/main/SKILL.md
```
