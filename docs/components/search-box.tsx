"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { usePathname } from "next/navigation";
import type { DocItem } from "@/lib/docs";
import { retargetVersion, versionFromPath } from "@/lib/versions";
import type { SearchPage } from "@/app/search-index.json/route";

interface Result {
  key: string;
  href: string;
  title: string;
  heading: string;
  snippet: string;
  score: number;
}

const MAX_RESULTS = 8;
const MAX_PER_PAGE = 3;

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** ~140 chars of `text` around the first query term. */
function snippetOf(text: string, terms: string[]): string {
  const lower = text.toLowerCase();
  const at = Math.min(...terms.map((t) => lower.indexOf(t)).filter((i) => i >= 0), Infinity);
  if (at === Infinity || text.length <= 140) return text.slice(0, 140);
  const start = Math.max(0, at - 40);
  const end = Math.min(text.length, start + 140);
  return `${start > 0 ? "…" : ""}${text.slice(start, end).trim()}${end < text.length ? "…" : ""}`;
}

/** Wraps query terms in <mark>; React escapes every text node, no innerHTML. */
function highlight(text: string, terms: string[]): ReactNode[] {
  const re = new RegExp(`(${terms.map(escapeRe).join("|")})`, "gi");
  return text.split(re).map((part, i) => (i % 2 ? <mark key={i} className="rounded-sm bg-emerald-100 text-slate-900">{part}</mark> : part));
}

/** Case-insensitive AND match. Rank: title > section heading > body; exact phrase breaks ties. */
function search(index: SearchPage[], query: string): Result[] {
  const q = query.trim().toLowerCase();
  const terms = [...new Set(q.split(/\s+/))].sort((a, b) => b.length - a.length);
  const all = (s: string) => terms.every((t) => s.includes(t));
  const results: Result[] = [];
  for (const page of index) {
    const title = page.title.toLowerCase();
    const hits: Result[] = [];
    if (all(`${title} ${page.description.toLowerCase()}`)) {
      hits.push({
        key: page.url,
        href: page.url,
        title: page.title,
        heading: "",
        snippet: snippetOf(page.description, terms),
        score: (all(title) ? 30 : 10) + (title.includes(q) ? 5 : 0),
      });
    }
    for (const s of page.sections) {
      const heading = s.heading.toLowerCase();
      const body = s.text.toLowerCase();
      if (!all(`${title} ${heading} ${body}`) || (!s.heading && !body)) continue;
      // A title-only hit is already covered by the page entry above.
      if (!terms.some((t) => heading.includes(t) || body.includes(t))) continue;
      hits.push({
        key: `${page.url}#${s.anchor}`,
        href: s.anchor ? `${page.url}#${s.anchor}` : page.url,
        title: page.title,
        heading: s.heading,
        snippet: snippetOf(s.text || page.description, terms),
        score:
          (all(heading) ? 20 : all(body) ? 10 : 5) + (heading.includes(q) || body.includes(q) ? 5 : 0),
      });
    }
    results.push(...hits.sort((a, b) => b.score - a.score).slice(0, MAX_PER_PAGE));
  }
  // Stable sort: equal scores keep sidebar reading order.
  return results.sort((a, b) => b.score - a.score).slice(0, MAX_RESULTS);
}

/** Sidebar search box (matches docs.capyshield.com). Full-text index loads on first focus. */
export function SearchBox({ initialIndex, versions }: { initialIndex: DocItem[]; versions: string[] }) {
  // Plain <a> below, so prefix basePath ourselves (usePathname omits it).
  const base = process.env.NEXT_BASE_PATH ?? "";
  // The index covers latest only; retarget hits into the version being viewed.
  const pathname = usePathname() ?? "";
  const latest = versions[0] ?? "";
  const current = versionFromPath(pathname, latest);
  const [query, setQuery] = useState("");
  const [isOpen, setIsOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [index, setIndex] = useState<SearchPage[] | null>(null);
  const loading = useRef(false);
  const [failed, setFailed] = useState(false);
  const inputRef = useRef<HTMLDivElement>(null);
  const inputEl = useRef<HTMLInputElement>(null);

  const load = () => {
    if (loading.current) return;
    loading.current = true;
    fetch(`${base}/search-index.json`)
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then(setIndex)
      .catch(() => {
        setFailed(true); // results fall back to titles/descriptions; "Searching…" must not stick
        loading.current = false; // retry on next focus
      });
  };

  // cmd+k / ctrl+k opens search from anywhere (cloud docs parity).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        inputEl.current?.focus();
        setIsOpen(true);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  // Until the full-text index arrives, search titles and descriptions only.
  const pages = useMemo<SearchPage[]>(
    () => index ?? initialIndex.map((d) => ({ url: d.slug, title: d.title, description: d.description, sections: [] })),
    [index, initialIndex],
  );
  const results = useMemo(() => (query.trim() ? search(pages, query) : []), [pages, query]);
  const terms = query.trim().split(/\s+/).filter(Boolean);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (inputRef.current && !inputRef.current.contains(e.target as Node)) setIsOpen(false);
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  const hrefOf = (r: Result) => {
    const [path, hash] = r.href.split("#");
    return `${base}${retargetVersion(`/${path}`, current, latest)}${hash ? `#${hash}` : ""}`;
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Escape") {
      setIsOpen(false);
      inputEl.current?.blur();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setIsOpen(true);
      if (results.length) setActive((a) => (a + (e.key === "ArrowDown" ? 1 : results.length - 1)) % results.length);
    } else if (e.key === "Enter" && isOpen && results[active]) {
      e.preventDefault();
      window.location.href = hrefOf(results[active]);
      setIsOpen(false);
    }
  };

  const showPanel = isOpen && query.trim() !== "";

  return (
    <div className="relative" ref={inputRef}>
      <label htmlFor="docs-search" className="sr-only">
        Search docs
      </label>
      <svg
        className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="11" cy="11" r="8" />
        <path d="M21 21l-4.3-4.3" />
      </svg>
      <input
        id="docs-search"
        ref={inputEl}
        type="search"
        role="combobox"
        aria-expanded={showPanel}
        aria-controls="docs-search-results"
        aria-autocomplete="list"
        aria-activedescendant={showPanel && results[active] ? `docs-search-${active}` : undefined}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(0);
          setIsOpen(true);
          load();
        }}
        onFocus={() => {
          setIsOpen(true);
          load();
        }}
        onKeyDown={onKeyDown}
        onBlur={() => setTimeout(() => setIsOpen(false), 150)}
        placeholder="Search docs…"
        aria-keyshortcuts="Meta+K Control+K"
        autoComplete="off"
        value={query}
        className="h-9 w-full rounded-lg border border-slate-200 bg-card pr-3 pl-9 text-sm text-slate-900 placeholder:text-slate-400 transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 focus:outline-none [&::-webkit-search-cancel-button]:hidden"
      />
      {showPanel && (
        <div className="absolute top-full right-0 left-0 z-10 mt-2 max-h-[min(24rem,70vh)] overflow-y-auto rounded-lg border border-slate-200 bg-card py-2 shadow-lg">
          {results.length > 0 ? (
            <ul id="docs-search-results" role="listbox" aria-label="Search results" className="space-y-1 px-2">
              {results.map((r, i) => (
                <li key={r.key} id={`docs-search-${i}`} role="option" aria-selected={i === active}>
                  <a
                    href={hrefOf(r)}
                    onMouseEnter={() => setActive(i)}
                    className={`block rounded px-3 py-2 text-sm transition-colors hover:bg-slate-50 ${i === active ? "bg-slate-50" : ""}`}
                  >
                    <p className="font-medium text-slate-900">
                      {highlight(r.title, terms)}
                      {r.heading && (
                        <span className="font-normal text-slate-500">
                          <span aria-hidden="true"> › </span>
                          <span className="sr-only">, section </span>
                          {highlight(r.heading, terms)}
                        </span>
                      )}
                    </p>
                    {r.snippet && <p className="mt-0.5 text-xs text-slate-500">{highlight(r.snippet, terms)}</p>}
                  </a>
                </li>
              ))}
            </ul>
          ) : (
            <p id="docs-search-results" role="status" className="px-5 py-2 text-sm text-slate-500">
              {index || failed ? <>No results for “{query.trim()}”</> : "Searching…"}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
