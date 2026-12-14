// Post-build: GitHub Pages can't send 301s, so every exact rule in public/_redirects (the old
// docs.capyshield.com/docs/<slug> URLs) becomes a static page that redirects instantly, with a
// canonical link so search engines move the ranking to the new URL. Wildcard rules are skipped.
// Usage (from docs/): node scripts/redirect-stubs.mjs out
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const out = process.argv[2] ?? "out";
const site = (process.env.SITE_URL ?? "https://docs.capyshield.com").replace(/\/$/, "");
const esc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

let n = 0;
for (const line of readFileSync("public/_redirects", "utf8").split("\n")) {
  const [from, to] = line.trim().split(/\s+/);
  if (!from || from.startsWith("#") || from.includes("*") || !to || !to.startsWith("/")) continue;
  const dir = join(out, from.replace(/^\/|\/$/g, ""));
  const file = join(dir, "index.html");
  if (existsSync(file)) continue; // the trailing-slash twin of a rule already written, or a real page
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    file,
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Moved</title>` +
      `<meta name="robots" content="noindex"><link rel="canonical" href="${esc(site + to)}">` +
      `<meta http-equiv="refresh" content="0; url=${esc(to)}"></head>` +
      `<body><p>This page moved to <a href="${esc(to)}">${esc(site + to)}</a>.</p></body></html>\n`,
  );
  n++;
}
console.log(`redirect-stubs: wrote ${n} redirect page(s) in ${out}`);
