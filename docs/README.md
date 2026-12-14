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
pnpm build
# GitHub project page (https://capyshield-hq.github.io/capyshield/):
NEXT_BASE_PATH=/capyshield pnpm build
# Custom domain: leave NEXT_BASE_PATH unset
pnpm start         # preview out/
```

## CI/CD

`.github/workflows/pages.yml` builds the site on every PR that touches `docs/`
and deploys `main` to GitHub Pages via `actions/deploy-pages`. Enable it once in
repo Settings -> Pages -> Source: "GitHub Actions".

## Layout

| Path | What |
|---|---|
| `content/docs/` | Pages (MDX). Sidebar order: `content/docs/meta.json`, `content/docs/commands/meta.json` |
| `public/demos/` | Terminal demo GIFs (also embedded in the root README) |
| `public/assets/` | Logo and mark |
| `public/images/how-it-works/` | Rendered diagrams |
| `diagrams/` | Mermaid sources for those diagrams ([how to re-render](diagrams/README.md)) |
| `demos/` | VHS tapes and fixtures that render `public/demos/*.gif` |
| `scripts/snapshots.mjs` | Snapshots each release tag's docs for versioned documentation |
| `scripts/csp-hashes.mjs` | Post-build: per-page `<meta>` CSP that allows inline scripts by sha256 only |
| `public/_headers` | Cloudflare security headers (HSTS, CSP, COOP/COEP/CORP, nosniff) and caching |
| `public/_redirects` | 301s from the old `/docs/*` URLs to the site root |
