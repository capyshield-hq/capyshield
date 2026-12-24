"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { keepVersion } from "@/lib/versions";

// Same footer as capyshield.com (layout, columns, links), with the site's relative links made absolute.
const SITE = "https://capyshield.com";
const REPO = "https://github.com/capyshield-hq/capyshield";

// Keep in step with capyshield.com's footer (same columns; Product lists the same products).
const COLUMNS: { title: string; links: { label: string; href: string }[] }[] = [
  {
    title: "Product",
    links: [
      { label: "Egress guard", href: `${SITE}/product/egress-guard` },
      { label: "AI agents and MCP", href: `${SITE}/product/ai-agents` },
      { label: "Code scanning", href: `${SITE}/product/code-scanning` },
      {
        label: "Vulnerability triage",
        href: `${SITE}/product/vulnerability-triage`,
      },
      { label: "GitHub App", href: `${SITE}/product/github-app` },
      { label: "Domain scans", href: `${SITE}/product/domain-scans` },
      { label: "Trust portal", href: "https://trust.capyshield.com" },
      { label: "Post-quantum readiness", href: `${SITE}/product/post-quantum` },
      { label: "Open-source checks", href: "https://trust.capyshield.com/oss" },
    ],
  },
  {
    title: "Resources",
    links: [
      { label: "Why us", href: `${SITE}/#why-us` },
      { label: "Pricing", href: `${SITE}/pricing` },
      { label: "Blog", href: `${SITE}/blog` },
      { label: "Docs", href: "/" },
      { label: "Status", href: "https://status.capyshield.com" },
    ],
  },
  {
    title: "Open source",
    links: [
      { label: "GitHub", href: REPO },
      { label: "Releases", href: `${REPO}/releases` },
      { label: "Issues", href: `${REPO}/issues` },
    ],
  },
  {
    title: "Company",
    links: [
      { label: "About", href: `${SITE}/about` },
      { label: "FAQs", href: `${SITE}/faq` },
      { label: "Contact", href: `${SITE}/contact` },
      { label: "Security", href: `${SITE}/security` },
      { label: "Instagram", href: "https://www.instagram.com/capyshield" },
      { label: "Threads", href: "https://www.threads.com/@capyshield" },
      {
        label: "LinkedIn",
        href: "https://www.linkedin.com/company/capyshield",
      },
    ],
  },
];

const LEGAL = [
  { label: "Terms", href: `${SITE}/terms` },
  { label: "DPA", href: `${SITE}/dpa` },
  { label: "Privacy", href: `${SITE}/privacy` },
  { label: "Refunds", href: `${SITE}/refund` },
];

function Arrow() {
  return (
    <svg
      className="h-3 w-3 opacity-60 group-hover:opacity-100"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M7 17 17 7M7 7h10v10" />
    </svg>
  );
}

/** Docs and capyshield.com pages stay in the tab with no arrow (as the site's own links do there);
 *  anything else (GitHub, status, trust portal, social) opens a new tab with an arrow. */
function FooterLink({
  href,
  children,
  className = "",
}: {
  href: string;
  children: ReactNode;
  className?: string;
}) {
  const pathname = usePathname() ?? "";
  if (href.startsWith("/")) {
    return (
      <Link href={keepVersion(href, pathname)} className={`hover:text-slate-900 ${className}`}>
        {children}
      </Link>
    );
  }
  if (href.startsWith(`${SITE}/`)) {
    return (
      <a href={href} className={`hover:text-slate-900 ${className}`}>
        {children}
      </a>
    );
  }
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={`group inline-flex items-center gap-1 hover:text-slate-900 ${className}`}
    >
      {children}
      <Arrow />
      <span className="sr-only">(opens in a new tab)</span>
    </a>
  );
}

export function DocsFooter({ year }: { year: number }) {
  const base = process.env.NEXT_BASE_PATH ?? "";
  // usePathname excludes NEXT_BASE_PATH, so this is the docs slug ("commands/report").
  const slug = usePathname().replace(/^\/|\/$/g, "");
  // The landing has no single source file, and /v<ver>/ snapshots are not edited on main.
  const editable = slug !== "" && !/^v\d+\.\d+\.\d+(\/|$)/.test(slug);
  // shrink-0: in a narrow brand column flexbox squeezed the 32px boxes into tall pills.
  const icon =
    "flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-card text-slate-500 hover:text-slate-900";

  return (
    // Rendered by DocsShell after <main> (its footer prop), in the sidebar-offset column: content uses the header's
    // container (max-w-[1200px], px-4 sm:px-6), so the edges line up with it.
    <footer className="border-t border-slate-200 bg-background py-12 text-sm text-slate-600">
      <div className="mx-auto grid max-w-[1200px] grid-cols-2 gap-8 px-4 sm:px-6 md:grid-cols-4 lg:grid-cols-[1.5fr_1fr_1fr_1fr_1fr]">
        <div className="col-span-2 md:col-span-4 lg:col-span-1">
          <span className="flex items-center gap-2.5 font-medium tracking-tight text-slate-900">
            {/* eslint-disable-next-line @next/next/no-img-element -- tiny brand mark, static export */}
            <img
              src={`${base}/assets/mark.png`}
              alt=""
              width={32}
              height={32}
              className="h-8 w-8"
            />
            <span className="flex flex-col">
              <span className="text-base leading-tight font-bold tracking-tight">
                CapyShield
              </span>
              <span className="text-[11px] leading-none font-normal text-emerald-700">
                SECURITY GUARD
              </span>
            </span>
          </span>
          <p className="mt-3 max-w-xs text-sm text-slate-500">
            Scans your domains, blocks secret leaks from installs, CI/CD and AI
            agents, and shows which vulnerabilities actually reach your code.
          </p>
          <div className="mt-5 flex flex-wrap items-center gap-2">
            <a
              href={REPO}
              target="_blank"
              rel="noopener noreferrer"
              aria-label="CapyShield on GitHub"
              className={icon}
            >
              <svg
                className="h-4 w-4"
                viewBox="0 0 24 24"
                fill="currentColor"
                aria-hidden="true"
              >
                <path d="M12 .5a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2.2c-3.3.7-4-1.4-4-1.4-.6-1.4-1.4-1.8-1.4-1.8-1.1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-6 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.5.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0C17.3 4.6 18.3 5 18.3 5c.7 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .5Z" />
              </svg>
            </a>
            <a
              href="mailto:support@capyshield.com"
              aria-label="Email support"
              className={icon}
            >
              <svg
                className="h-4 w-4"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <rect width="20" height="16" x="2" y="4" rx="2" />
                <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />
              </svg>
            </a>
            <a
              href="mailto:support@capyshield.com"
              className="text-xs hover:text-slate-900"
            >
              support@capyshield.com
            </a>
          </div>
        </div>
        {COLUMNS.map((col) => (
          <div key={col.title}>
            <h3 className="mb-3 text-xs font-semibold tracking-wide text-slate-900 uppercase">
              {col.title}
            </h3>
            <ul className="space-y-2">
              {col.links.map((l) => (
                <li key={l.label}>
                  <FooterLink href={l.href}>{l.label}</FooterLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="mx-auto mt-10 flex max-w-[1200px] flex-col justify-between gap-2 border-t border-slate-200 px-4 pt-6 text-xs text-slate-500 sm:flex-row sm:px-6">
        <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span>© {year} CapyShield. All rights reserved.</span>
          <span className="flex gap-3">
            {LEGAL.map((l) => (
              <FooterLink key={l.label} href={l.href}>
                {l.label}
              </FooterLink>
            ))}
          </span>
        </span>
        <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
          {editable && (
            <FooterLink
              href={`${REPO}/edit/main/docs/content/docs/${slug}.mdx`}
            >
              Edit this page
            </FooterLink>
          )}
          <FooterLink href={REPO}>Open-source CLI · Apache-2.0</FooterLink>
        </span>
      </div>
    </footer>
  );
}
