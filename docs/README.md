# CapyShield Documentation

Source of [docs.capyshield.com](https://docs.capyshield.com): Fumadocs
(Next.js) with a static export.

## Local development

```bash
cd docs
pnpm install
pnpm dev           # http://localhost:3000
```

## Production build (static export to `out/`)

```bash
pnpm build        # production: served at the domain root, no base path
# Optional: NEXT_BASE_PATH=/sub pnpm build  (only if hosted under a sub-path)
pnpm start         # preview out/
```

## CI/CD

Production is Cloudflare Pages, served at the root of docs.capyshield.com.
`.github/workflows/pages.yml` builds the site on every PR that touches `docs/`
(no deploy) and deploys `docs/out` with `wrangler pages deploy` on a push to
`main` or a manual run on `main`. It needs, once, in repo Settings: a
`production` environment with the secrets `CLOUDFLARE_API_TOKEN` (Cloudflare
Pages: Edit) and `CLOUDFLARE_ACCOUNT_ID`, and the variable
`CF_PAGES_PROJECT_DOCS` (the Pages project name). The deploy fails loudly if
any is missing.

## Layout

| Path | What |
|---|---|
| `content/docs/` | Pages (MDX). Sidebar order: `content/docs/meta.json`, `content/docs/commands/meta.json`, `content/docs/cloud/meta.json` |
| `public/demos/` | Terminal demo GIFs (also embedded in the root README) |
| `public/assets/` | Logo and mark |
| `public/images/how-it-works/` | Rendered diagrams |
| `diagrams/` | Mermaid sources for those diagrams ([how to re-render](diagrams/README.md)) |
| `demos/` | VHS tapes and fixtures that render `public/demos/*.gif` |
| `scripts/snapshots.mjs` | Snapshots each release tag's docs for versioned documentation |
| `scripts/csp-hashes.mjs` | Post-build: per-page `<meta>` CSP that allows inline scripts by sha256 only |
| `public/_headers` | Cloudflare security headers (HSTS, CSP, COOP/COEP/CORP, nosniff) and caching |
| `public/_redirects` | 301s from the old `/docs/*` URLs to the site root |
