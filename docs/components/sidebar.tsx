"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { DocGroup, DocItem } from "@/lib/docs";
import { versionFromPath, versionHref } from "@/lib/versions";
import { SearchBox } from "./search-box";
import { VersionSelect } from "./version-select";
import { Logo } from "./logo";

function currentSlug(pathname: string): string {
  // pathname is basePath-free (usePathname); drop an optional /v<version> prefix.
  return pathname
    .replace(/^\/(v\d+\.\d+\.\d+)?/, "")
    .replace(/^\//, "")
    .replace(/\/$/, "");
}

function CategoryGroup({
  heading,
  items,
  active,
  hrefFor,
  onNavigate,
}: {
  heading: string;
  items: DocItem[];
  active: string;
  hrefFor: (slug: string) => string;
  onNavigate?: () => void;
}) {
  return (
    <div className="mb-6 last:mb-0">
      <p className="mb-2 px-2 text-sm font-bold tracking-tight text-slate-900">{heading}</p>
      <nav className="space-y-1" aria-label={heading}>
        {items.map((item) => {
          const isActive = active === item.slug;
          return (
            <Link
              key={item.slug}
              href={hrefFor(item.slug)}
              aria-current={isActive ? "page" : undefined}
              onClick={onNavigate}
              className={`flex items-center rounded px-2 py-1.5 text-[13px] transition-colors ${
                isActive
                  ? "bg-emerald-50 font-medium text-emerald-800"
                  : "text-slate-600 hover:bg-slate-50 hover:text-slate-900"
              }`}
            >
              {item.title}
            </Link>
          );
        })}
      </nav>
    </div>
  );
}

/** lucide PanelLeft. */
export function PanelLeft() {
  return (
    <svg className="size-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect width="18" height="18" x="3" y="3" rx="2" />
      <path d="M9 3v18" />
    </svg>
  );
}

/** Sidebar navigation with the version select (matches docs.capyshield.com). */
export function Sidebar({
  groups,
  searchIndex,
  versions,
  open,
  onClose,
  onCollapse,
}: {
  groups: DocGroup[];
  searchIndex: DocItem[];
  versions: string[];
  open: boolean;
  onClose: () => void;
  onCollapse?: () => void;
}) {
  const pathname = usePathname() ?? "";
  const active = currentSlug(pathname);
  // Links stay in the version being viewed; latest is unversioned.
  const latest = versions[0] ?? "";
  const current = versionFromPath(pathname, latest);
  const hrefFor = (slug = "") => versionHref(current, slug, "", latest);
  return (
    <>
      {open && (
        <button
          type="button"
          aria-label="Close menu"
          onClick={onClose}
          className="fixed inset-0 z-40 bg-black/50 lg:hidden"
        />
      )}
      <aside
        id="docs-sidebar-drawer"
        className={`fixed inset-y-0 left-0 z-50 flex w-64 flex-col overflow-y-auto border-r border-slate-200 bg-background px-4 py-6 transition-[translate,visibility] duration-300 ${
          // Closed mobile drawer: invisible so it leaves the tab order (visibility
          // flips after the slide-out); desktop collapse lives in global.css.
          open ? "translate-x-0" : "-translate-x-full max-lg:invisible"
        } lg:translate-x-0`}
      >
        <div className="mb-6 flex items-center justify-between px-1">
          <Link href={hrefFor()} aria-label="CapyShield Docs home">
            <Logo />
          </Link>
          {onCollapse && (
            <button
              type="button"
              onClick={onCollapse}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="hidden size-8 items-center justify-center rounded-full text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none lg:flex"
            >
              <PanelLeft />
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close menu"
            className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 text-slate-600 transition-colors hover:bg-slate-50 lg:hidden"
          >
            <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M18 6 6 18M6 6l12 12" />
            </svg>
          </button>
        </div>
        <div className="mb-6 px-1">
          <SearchBox initialIndex={searchIndex} versions={versions} />
          <div className="mt-3">
            <VersionSelect versions={versions} />
          </div>
        </div>
        <div className="px-1">
          {groups.map((g) => (
            <CategoryGroup key={g.heading} {...g} active={active} hrefFor={hrefFor} onNavigate={onClose} />
          ))}
        </div>
      </aside>
    </>
  );
}
