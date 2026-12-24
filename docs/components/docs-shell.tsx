"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { keepVersion } from "@/lib/versions";
import type { DocGroup, DocItem } from "@/lib/docs";
import { PanelLeft, Sidebar } from "./sidebar";
import { Logo } from "./logo";
import { ThemeToggle } from "./theme-toggle";

const SITE = "https://capyshield.com";
const GITHUB = "https://github.com/capyshield-hq/capyshield";

function GithubMark({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
    </svg>
  );
}

/** Desktop sidebar collapse: an attribute on <html> (set pre-paint by the
 *  inline script in app/layout.tsx) plus the same localStorage key. */
function setSidebarCollapsed(collapsed: boolean) {
  if (collapsed) document.documentElement.dataset.sidebar = "collapsed";
  else delete document.documentElement.dataset.sidebar;
  try {
    if (collapsed) localStorage.setItem("capyshield-sidebar", "collapsed");
    else localStorage.removeItem("capyshield-sidebar");
  } catch {}
}

const ghost = "rounded-lg px-3 py-2 text-sm font-medium text-slate-600 transition-colors hover:bg-slate-50 hover:text-slate-900";

/** Docs chrome: sidebar, top bar and content grid (matches docs.capyshield.com). */
export function DocsShell({
  groups,
  searchIndex,
  versions,
  children,
  footer,
}: {
  groups: DocGroup[];
  searchIndex: DocItem[];
  versions: string[];
  children: ReactNode;
  /** Rendered after <main>, inside the sidebar-offset column, so it lines up with the header. */
  footer?: ReactNode;
}) {
  const pathname = usePathname() ?? "";
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLButtonElement>(null);

  // Escape closes the mobile drawer and returns focus to the menu button.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      menuRef.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <div className="min-h-screen">
      <Sidebar
        groups={groups}
        searchIndex={searchIndex}
        versions={versions}
        open={open}
        onClose={() => setOpen(false)}
        onCollapse={() => setSidebarCollapsed(true)}
      />
      <div data-docs-content className="transition-[padding] duration-300 lg:pl-64">
        <header className="sticky top-0 z-40 border-b border-slate-200 bg-background/90 backdrop-blur">
          {/* Same 12-column grid as the article, so the right cluster ends at the article column (live docs). */}
          <div className="mx-auto flex h-16 w-full max-w-[1200px] items-center justify-between gap-4 px-4 sm:px-6 xl:grid xl:grid-cols-12 xl:gap-8">
            <div className="flex items-center gap-2 xl:col-span-8 xl:justify-between">
              <button
                ref={menuRef}
                type="button"
                onClick={() => setOpen(true)}
                aria-label="Open menu"
                aria-controls="docs-sidebar-drawer"
                aria-expanded={open}
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 text-slate-600 transition-colors hover:bg-slate-50 lg:hidden"
              >
                <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                  <path d="M4 6h16M4 12h16M4 18h16" />
                </svg>
              </button>
              <Link href={keepVersion("/", pathname)} className="lg:hidden" aria-label="CapyShield Docs home">
                <Logo />
              </Link>
              <div className="flex items-center gap-2">
              {/* Shown only while collapsed (CSS in global.css keys off html[data-sidebar]). */}
              <button
                  data-sidebar-expand
                  type="button"
                  onClick={() => setSidebarCollapsed(false)}
                  aria-label="Expand sidebar"
                  title="Expand sidebar"
                  className="hidden size-8 shrink-0 items-center justify-center rounded-full text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none lg:flex"
                >
                  <PanelLeft />
                </button>
              <nav className="hidden gap-1 lg:flex" aria-label="Sites">
                <a href={SITE} className={ghost}>Home</a>
                <a href={`${SITE}/pricing`} className={ghost}>Pricing</a>
                <a href={`${SITE}/blog`} className={ghost}>Blog</a>
                <a href="https://app.capyshield.com" className={ghost}>Dashboard</a>
              </nav>
              </div>
              <div className="hidden items-center gap-2 lg:flex">
              <ThemeToggle />
              <a
                href={GITHUB}
                target="_blank"
                rel="noreferrer"
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-slate-200 px-3 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900"
              >
                <GithubMark />
                Open source
                <span className="sr-only">(opens in a new tab)</span>
              </a>
              </div>
            </div>
            <div className="flex items-center gap-1 sm:gap-2 lg:hidden">
              <ThemeToggle />
              <a
                href={GITHUB}
                target="_blank"
                rel="noreferrer"
                aria-label="Open source on GitHub"
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 text-slate-600 transition-colors hover:bg-slate-50"
              >
                <GithubMark />
                <span className="sr-only">(opens in a new tab)</span>
              </a>
              <a href={SITE} className={ghost}>Home</a>
              <a href={`${SITE}/pricing`} className={`${ghost} max-sm:hidden`}>Pricing</a>
              <a href={`${SITE}/blog`} className={`${ghost} max-sm:hidden`}>Blog</a>
              <a href="https://app.capyshield.com" className={`${ghost} max-sm:hidden`}>Dashboard</a>
            </div>
          </div>
        </header>
        <main className="mx-auto max-w-[1200px] px-4 py-10 sm:px-6">{children}</main>
        {footer}
      </div>
    </div>
  );
}
