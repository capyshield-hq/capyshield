// Postbuild for the docs static export: gives every exported page a <meta> CSP whose script-src allows only its
// own inline scripts, by sha256 hash, instead of 'unsafe-inline'. Usage (from docs/): node scripts/csp-hashes.mjs out
//
// Why a meta tag per page, not the _headers CSP: Next inlines per-page RSC payload scripts (self.__next_f.push(...)),
// so each page has its own ~35 hashes (hundreds across the export). Pages' _headers caps a line at 2,000 characters and
// a file at 100 rules, so they can't go there. Two policies (header + meta) both apply, and a script must pass both:
// the header keeps the hosts, frame-ancestors and the other directives per route; the meta takes 'unsafe-inline' away.
// The meta's script-src is every script-src source in out/_headers (all routes' hosts; the
// header still narrows hosts per route) minus 'unsafe-inline', plus this page's hashes.
// Data blocks (type="application/ld+json") are not executed, so CSP doesn't check them; they get no hash.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";

// Everything but script-src (which is per page). `frame-ancestors` is ignored in a meta tag, so the docs
// can't block framing on GitHub Pages; no other directive is lost.
const POLICY =
  "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; " +
  "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'";
import { join } from "node:path";

const SCRIPT = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const JS_TYPES = new Set(["", "text/javascript", "application/javascript", "module"]);

// Bodies of the inline scripts the browser would run (no src, a JavaScript type).
export function inlineScripts(html) {
  const out = [];
  for (const [, attrs, body] of html.matchAll(SCRIPT)) {
    if (/\ssrc\s*=/i.test(attrs)) continue;
    const type = (attrs.match(/\stype\s*=\s*["']?([^"'\s>]*)/i)?.[1] ?? "").toLowerCase();
    if (JS_TYPES.has(type)) out.push(body);
  }
  return out;
}

export const sha256 = (body) => `'sha256-${createHash("sha256").update(body, "utf8").digest("base64")}'`;

// Every script-src source named anywhere in a _headers file, minus 'unsafe-inline'.
export function scriptSources(headers) {
  const set = new Set();
  for (const [, list] of headers.replace(/^\s*#.*$/gm, "").matchAll(/script-src ([^;\n]*)/g))
    for (const s of list.trim().split(/\s+/)) if (s !== "'unsafe-inline'") set.add(s);
  return [...set];
}

const META = /<meta http-equiv="Content-Security-Policy"[^>]*>/;

// The page with its CSP meta, placed after <meta charset> (which must stay in the first 1024 bytes) and so before
// any script; the meta only governs what the parser meets after it.
export function withCsp(html, sources) {
  html = html.replace(META, "");
  const hashes = [...new Set(inlineScripts(html).map(sha256))];
  const meta = `<meta http-equiv="Content-Security-Policy" content="${POLICY}; script-src ${[...sources, ...hashes].join(" ")}"/>`;
  const at = html.match(/<meta charset="utf-8"\s*\/?>/i) ?? html.match(/<head[^>]*>/i);
  if (!at) throw new Error("no <head> to put the CSP meta in");
  const i = at.index + at[0].length;
  return html.slice(0, i) + meta + html.slice(i);
}

// Problems with a page's CSP meta: missing, after a script, or an inline script without its hash.
export function uncovered(html) {
  const meta = html.match(META);
  if (!meta) return ["no CSP meta"];
  const problems = [];
  const firstScript = html.search(/<script\b/i);
  if (firstScript !== -1 && firstScript < meta.index) problems.push("CSP meta comes after a script");
  if (/script-src[^;"]*'unsafe-inline'/.test(meta[0])) problems.push("CSP meta allows 'unsafe-inline'");
  for (const body of inlineScripts(html))
    if (!meta[0].includes(sha256(body))) problems.push(`inline script not hashed: ${body.slice(0, 60)}`);
  return problems;
}

export const htmlFiles = (dir) =>
  readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((e) => e.isFile() && e.name.endsWith(".html"))
    .map((e) => join(e.parentPath, e.name));

if (import.meta.url === `file://${process.argv[1]}`) {
  const dir = process.argv[2] ?? "out";
  // GitHub Pages sends no CSP header, so this meta tag is the whole policy (see POLICY). A host that
  // does honor _headers (Cloudflare/Netlify) still gets its script-src hosts merged in.
  const headers = join(dir, "_headers");
  const sources = existsSync(headers) ? scriptSources(readFileSync(headers, "utf8")) : ["'self'"];
  const files = htmlFiles(dir);
  for (const f of files) {
    const html = withCsp(readFileSync(f, "utf8"), sources);
    const problems = uncovered(html);
    if (problems.length) throw new Error(`${f}: ${problems.join("; ")}`);
    writeFileSync(f, html);
  }
  console.log(`csp-hashes: ${files.length} pages in ${dir} got a hashed script-src`);
}
