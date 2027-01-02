// Postbuild for the docs static export: removes what would tell a scanner (Wappalyzer, BuiltWith, a look at one chunk)
// our exact stack, then fails the build if anything is left. Usage (from docs/): node scripts/scrub-build.mjs out
// Runs after `next build` and before csp-hashes.mjs, which hashes the inline scripts as they end up.
//
// What it rewrites, in every .js and .html file:
// - pnpm store paths Turbopack bakes in (`f.ab="/ROOT/node_modules/.pnpm/next@16.5.3_@types+node@…/node_modules/next/…"`,
//   ncc's __dirname): cut to `/node_modules/next/…`. They list Next, React and other package versions.
// - Next's and React's versions (`window.next={version:"16.5.3"}`, React's `version:"19.3.0-canary-…"`), as every exact
//   string literal: react-dom compares its version with React's at start-up, so both sides must change together.
// - Any other library version in a `version:"1.2.3"` / `.version="1.2.3"` assignment (core-js): only there, so a
//   version-looking string that is page content stays.
// Then it checks that no file still has one, and that every page loading Next's runtime inlines nextVersionScript
// (app/layout.tsx), which strips `window.next.version` at runtime.
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

const SEMVER = String.raw`\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?`;
const PNPM_PATH = /\/node_modules\/\.pnpm\/[^/"'`\s]+\/node_modules\//g;
const VERSION_ASSIGN = new RegExp(String.raw`(\b\w*[vV]ersion\s*[:=]\s*)(["'])(${SEMVER})\2`, "g");

// Next's and React's versions as installed here (React: the copy Next bundles for the App Router).
const req = createRequire(new URL("../package.json", import.meta.url));
const nextDir = dirname(req.resolve("next/package.json"));
const versions = [JSON.parse(readFileSync(join(nextDir, "package.json"), "utf8")).version];
const react = readFileSync(join(nextDir, "dist/compiled/react/cjs/react.production.js"), "utf8");
for (const [, v] of react.matchAll(new RegExp(`version = "(${SEMVER})"`, "g"))) versions.push(v);

const layout = readFileSync(new URL("../app/layout.tsx", import.meta.url), "utf8");
const script = layout.match(/const nextVersionScript =\s*'([^'\\]*)';/)?.[1];
if (!script) throw new Error("app/layout.tsx: nextVersionScript not found");

function scrub(text) {
  let out = text.replace(PNPM_PATH, "/node_modules/");
  // Plain string replacement, no regex built from data.
  for (const v of versions) for (const q of ['"', "'"]) out = out.split(q + v + q).join(q + q);
  return out.replace(VERSION_ASSIGN, "$1$2$2");
}

function problems(file, text) {
  const out = [];
  for (const m of text.match(PNPM_PATH) ?? []) out.push(`${file}: pnpm store path (${m.slice(0, 80)})`);
  for (const m of text.matchAll(VERSION_ASSIGN)) out.push(`${file}: library version (${m[0]})`);
  for (const v of versions) if (text.includes(`"${v}"`) || text.includes(`'${v}'`)) out.push(`${file}: version ${v}`);
  if (file.endsWith(".html") && /<script\b[^>]*\ssrc=/i.test(text) && !text.includes(script))
    out.push(`${file}: no nextVersionScript`);
  return out;
}

const dir = process.argv[2];
if (!dir) throw new Error("usage: node scripts/scrub-build.mjs <out dir>");
const files = readdirSync(dir, { recursive: true, withFileTypes: true })
  .filter((e) => e.isFile() && /\.(js|mjs|html)$/.test(e.name))
  .map((e) => join(e.parentPath, e.name));
if (!files.length) throw new Error(`${dir}: no .js or .html files`);
let changed = 0;
const left = [];
for (const f of files) {
  const before = readFileSync(f, "utf8");
  const after = scrub(before);
  if (after !== before) writeFileSync(f, after), changed++;
  left.push(...problems(f, after));
}
if (left.length) {
  console.error(left.slice(0, 50).join("\n"));
  throw new Error(`scrub-build: ${left.length} version leaks left`);
}
console.log(`scrub-build: ${changed} of ${files.length} files rewritten, no versions left`);
