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

Production is GitHub Pages, served at the root of docs.capyshield.com (`public/CNAME`).
`.github/workflows/pages.yml` builds the site on every PR that touches `docs/` (no
deploy) and deploys `docs/out` from `main` with `actions/deploy-pages`. No secrets:
the deploy job uses the workflow's own token. One-time setup: Settings → Pages →
Source "GitHub Actions", custom domain `docs.capyshield.com`, Enforce HTTPS; verify
the domain in the org's Pages settings; DNS `CNAME docs → capyshield-hq.github.io`
(unproxied).

GitHub Pages sets no custom headers and no redirects:

- Security comes from the per-page `<meta>` CSP (`scripts/csp-hashes.mjs`, inline
  scripts allowed by sha256 only), GitHub's enforced HTTPS, and capyshield.com's
  HSTS policy (`includeSubDomains; preload`). Framing can't be blocked from a meta tag.
- Old `/docs/<slug>` URLs are static redirect pages (`scripts/redirect-stubs.mjs`).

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
| `scripts/redirect-stubs.mjs` | Post-build: a static redirect page for every exact rule in `public/_redirects` |
| `public/CNAME` | Custom domain for GitHub Pages |
| `public/_redirects` | Old `/docs/*` → new URL map (source for the redirect pages) |
