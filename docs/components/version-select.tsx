"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { MAX_VERSION_ITEMS, retargetVersion, versionFromPath } from "@/lib/versions";

/**
 * Docs version picker: searchable dropdown (same system as the cloud
 * SearchBox), capped at the last MAX_VERSION_ITEMS releases.
 */
export function VersionSelect({ versions }: { versions: string[] }) {
  const pathname = usePathname() ?? "";
  const router = useRouter();
  const latest = versions[0] ?? "";
  const current = versionFromPath(pathname, latest);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    return versions.filter((v) => !q || v.includes(q)).slice(0, MAX_VERSION_ITEMS);
  }, [query, versions]);

  function go(version: string) {
    setOpen(false);
    setQuery("");
    router.push(retargetVersion(pathname, version, latest));
  }

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-200 bg-background px-3 py-2 text-[13px] text-slate-900 shadow-sm transition-colors hover:bg-slate-50"
      >
        <span className="flex items-center gap-2">
          <span className="font-mono text-xs text-slate-500">Version</span>
          <span className="font-medium">v{current}</span>
          {current === latest && (
            <span className="rounded-full bg-emerald-50 px-1.5 py-0.5 text-[11px] font-medium text-emerald-700">
              latest
            </span>
          )}
        </span>
        <svg
          className="h-4 w-4 shrink-0 text-slate-400 transition-transform"
          style={{ transform: open ? "rotate(180deg)" : undefined }}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="m6 9 6 6 6-6" />
        </svg>
      </button>
      {open && (
        <div
          role="listbox"
          aria-label="Docs version"
          className="absolute left-0 right-0 top-full z-50 mt-1 overflow-hidden rounded-lg border border-slate-200 bg-popover text-popover-foreground shadow-lg"
        >
          <div className="border-b border-slate-100 p-1.5">
            <input
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search versions…"
              aria-label="Search versions"
              className="w-full rounded-md bg-slate-50 px-2 py-1.5 text-[13px] outline-none placeholder:text-slate-400 focus:bg-background"
            />
          </div>
          <ul className="max-h-64 overflow-auto p-1">
            {items.map((v) => (
              <li key={v}>
                <button
                  type="button"
                  role="option"
                  aria-selected={v === current}
                  onClick={() => go(v)}
                  className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[13px] text-slate-600 transition-colors hover:bg-slate-50 hover:text-slate-900"
                >
                  <span className="font-mono text-xs">v{v}</span>
                  {v === latest && (
                    <span className="rounded-full bg-emerald-50 px-1.5 py-0.5 text-[11px] font-medium text-emerald-700">
                      latest
                    </span>
                  )}
                  {v === current && (
                    <svg
                      className="ml-auto h-4 w-4 text-emerald-700"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <path d="M20 6 9 17l-5-5" />
                    </svg>
                  )}
                </button>
              </li>
            ))}
            {items.length === 0 && (
              <li className="px-2 py-1.5 text-[13px] text-slate-500">
                No versions match &ldquo;{query}&rdquo;.
              </li>
            )}
          </ul>
          <p className="border-t border-slate-100 px-3 py-1.5 text-[11px] text-slate-400">
            Showing {items.length} of {versions.length} releases · max {MAX_VERSION_ITEMS}
          </p>
        </div>
      )}
    </div>
  );
}
