// Regenerate report-compiled.css from report.css (Tailwind v4 preflight + plain CSS).
// Run from the repo root:  node crates/capyshield-cli/templates/compile-report-css.mjs
// Requires docs/node_modules (pnpm install in docs/ once).
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const root = process.cwd();
const dir = path.join(root, "crates/capyshield-cli/templates");
const cssPath = path.join(dir, "report.css");
const outPath = path.join(dir, "report-compiled.css");
const nm = (p) => path.join(root, "docs/node_modules", p);

let css = fs.readFileSync(cssPath, "utf8").replace(
  '@import "tailwindcss"',
  `@import "${nm("tailwindcss/index.css")}"`,
);
const postcss = (await import(pathToFileURL(nm("postcss/lib/postcss.js")).href)).default;
const tw = (await import(pathToFileURL(nm("@tailwindcss/postcss/dist/index.mjs")).href)).default;
const result = await postcss([tw()]).process(css, { from: cssPath, to: outPath });
fs.writeFileSync(outPath, result.css);
console.log(`wrote ${outPath} (${result.css.length} bytes)`);
