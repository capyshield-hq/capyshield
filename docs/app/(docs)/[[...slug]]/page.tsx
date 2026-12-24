import { getVersionSource, source } from "@/lib/source";
import { DocsBody } from "fumadocs-ui/layouts/docs/page";
import { notFound } from "next/navigation";
import { getMDXComponents, Glossary } from "@/components/mdx";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { createRelativeLink } from "fumadocs-ui/mdx";
import { keepVersion, versionHref } from "@/lib/versions";
import { getVersions } from "@/lib/releases";
import { ALL_DOCS, DOC_GROUPS, groupOf } from "@/lib/docs";
import { DocsCta } from "@/components/docs-cta";
import { JsonLd, SITE_NAME, SITE_URL, mdPath, pageUrl } from "@/lib/seo";

/** FAQPage entries from a page's "## Frequently asked questions" section (### question + answer). */
function faqFrom(md: string) {
  const plain = (t: string) =>
    t
      .replace(/\[#[^\]]*\]/g, "")
      .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
      .replace(/[`*]/g, "")
      .replace(/\s+/g, " ")
      .trim();
  const section = md
    .split(/^## /m)
    .find((s) => s.startsWith("Frequently asked questions"));
  return (section?.split(/^### /m).slice(1) ?? []).map((qa) => {
    const [q, ...a] = qa.split("\n");
    return {
      "@type": "Question",
      name: plain(q),
      acceptedAnswer: { "@type": "Answer", text: plain(a.join(" ")) },
    };
  });
}

/** Older releases live at /v<version>/<slug>; latest is unversioned. */
function splitVersion(slug?: string[]): {
  version: string | null;
  rest?: string[];
} {
  const m = slug?.[0]?.match(/^v(\d+\.\d+\.\d+)$/);
  if (!m) return { version: null, rest: slug };
  return { version: m[1], rest: slug!.slice(1) };
}

const iconProps = {
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 2,
  strokeLinecap: "round",
  strokeLinejoin: "round",
  "aria-hidden": true,
} as const;

/** Card icons for the docs landing (matches docs.capyshield.com). */
const ICONS: Record<string, ReactNode> = {
  installation: (
    <svg {...iconProps} className="h-full w-full">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" y1="15" x2="12" y2="3" />
    </svg>
  ),
  quickstart: (
    <svg {...iconProps} className="h-full w-full">
      <path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" />
      <path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" />
      <path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0" />
      <path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5" />
    </svg>
  ),
  "egress-guard": (
    <svg {...iconProps} className="h-full w-full">
      <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  ),
  vex: (
    <svg {...iconProps} className="h-full w-full">
      <circle cx="12" cy="12" r="10" />
      <path d="M9.09 9.09a3 3 0 0 1 5.83 1c0 2-3 3-3 3" />
      <path d="M12 17h.01" />
    </svg>
  ),
  "post-quantum": (
    <svg {...iconProps} className="h-full w-full">
      <path d="M2 12a10 10 0 0 1 20 0 10 10 0 0 1-20 0Z" />
      <path d="M12 8v4l3 3" />
    </svg>
  ),
};

function iconFor(slug: string): ReactNode {
  const leaf = slug.split("/").pop() ?? slug;
  return (
    ICONS[leaf] ??
    (slug.startsWith("cloud/") ? (
      <svg {...iconProps} className="h-full w-full">
        <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z" />
      </svg>
    ) : (
      <svg {...iconProps} className="h-full w-full">
        <polyline points="4 17 10 11 4 5" />
        <line x1="12" y1="19" x2="20" y2="19" />
      </svg>
    ))
  );
}

/** Shown only when a real per-release snapshot is being rendered. The picker lives in the sidebar. */
function VersionBanner({
  version,
  latestHref,
}: {
  version: string;
  latestHref: string;
}) {
  return (
    // As wide as its text (never wider than the page's description), so it reads as a note, not a page-wide bar.
    <p
      role="note"
      className="mb-6 flex w-fit max-w-2xl items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] leading-relaxed text-amber-900"
    >
      <svg
        aria-hidden="true"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={2}
        strokeLinecap="round"
        strokeLinejoin="round"
        className="mt-0.5 size-4 shrink-0 text-amber-600"
      >
        <path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" />
        <line x1="12" y1="9" x2="12" y2="13" />
        <line x1="12" y1="17" x2="12.01" y2="17" />
      </svg>
      <span>
        These are the <span className="font-mono font-medium">v{version}</span>{" "}
        docs and may differ from the latest release.{" "}
        <a
          className="font-medium whitespace-nowrap underline underline-offset-4"
          href={latestHref}
        >
          Go to latest
        </a>
      </span>
    </p>
  );
}

/**
 * Honest dead-end for versioned pages with no faithful content to show:
 * either the release predates captured snapshots, or the page did not exist
 * in that release yet. Never substitutes latest content under an old URL.
 */
function SnapshotNotice({
  kind,
  version,
  versions,
  latestHref,
  pageTitle,
}: {
  kind: "missing-snapshot" | "not-in-version";
  version: string;
  versions: string[];
  latestHref: string;
  pageTitle: string;
}) {
  const latest = versions[0] ?? "";
  return (
    <div>
      <p className="font-mono text-xs tracking-widest text-emerald-700 uppercase">
        Versioned documentation
      </p>
      <h1 className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
        {kind === "missing-snapshot"
          ? `No docs snapshot for v${version}`
          : `“${pageTitle}” is not in v${version}`}
      </h1>
      <p className="mt-3 max-w-2xl text-[15px] leading-relaxed text-slate-600">
        {kind === "missing-snapshot"
          ? `CapyShield v${version} was released before per-release documentation snapshots were captured, so there is no faithful copy of this page from that release to show. Rather than pass off the current docs as v${version}'s, the same page as it exists in the latest release is linked below.`
          : `This page did not exist in v${version} yet — it was added in a later release. The same page as it exists in the latest release is linked below.`}
      </p>
      <div className="mt-6 flex flex-wrap gap-3">
        <a
          href={latestHref}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white shadow-sm transition hover:bg-emerald-700"
        >
          Read in latest (v{latest})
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
            <path d="M5 12h14" />
            <path d="m12 5 7 7-7 7" />
          </svg>
        </a>
        <a
          href={`https://github.com/capyshield-hq/capyshield/releases/tag/v${version}`}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50"
        >
          Release v{version} on GitHub
          <span aria-hidden="true">↗</span>
          <span className="sr-only">(opens in a new tab)</span>
        </a>
      </div>
    </div>
  );
}

/** "Getting started" -> "getting-started": anchor for a landing section. */
const groupAnchor = (heading: string) =>
  heading
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");

/**
 * The docs home, for latest and for every snapshot (with `snapshot`). The
 * layout is the same; a snapshot's cards link into that version, show its own
 * page titles and descriptions, and skip pages it did not have yet.
 */
function Landing({
  latest,
  version,
  snapshot,
}: {
  latest: string;
  version?: string;
  snapshot?: ReturnType<typeof getVersionSource>;
}) {
  const base = process.env.NEXT_BASE_PATH ?? "";
  const ver = version ?? latest;
  const groups = DOC_GROUPS.map((group) => ({
    heading: group.heading,
    items: group.items.flatMap((item) => {
      if (!snapshot) return [item];
      const page = snapshot.getPage(item.slug.split("/"));
      if (!page) return [];
      return [
        {
          ...item,
          title: page.data.title ?? item.title,
          description: page.data.description ?? item.description,
        },
      ];
    }),
  })).filter((group) => group.items.length > 0);
  const scanHref =
    !snapshot || snapshot.getPage(["commands", "scan"])
      ? versionHref(ver, "commands/scan", base, latest)
      : null;
  return (
    <>
      {version && (
        <VersionBanner
          version={version}
          latestHref={versionHref(latest, "", base, latest)}
        />
      )}
      <div className="xl:grid xl:grid-cols-12 xl:gap-8">
        <div className="xl:col-span-8">
          <p className="font-mono text-xs tracking-widest text-emerald-700 uppercase">
            Documentation
          </p>
          <h1 className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
            One security layer for your code, dependencies, infrastructure, and
            AI agents.
          </h1>
          <p className="mt-3 max-w-2xl text-lg text-slate-600">
            Egress guard, secret scanning, CVE reachability (OpenVEX), and CI,
            container, Kubernetes and MCP audits, in one self-contained Rust
            binary. Runs locally. No account, no telemetry.
            {scanHref && (
              <>
                {" "}
                New here? Run{" "}
                <a
                  href={scanHref}
                  className="font-mono text-base text-emerald-700 underline underline-offset-4"
                >
                  capyshield scan my-app/
                </a>{" "}
                to check a whole project in one command.
              </>
            )}
          </p>
          {groups.map((group) => (
            <section
              key={group.heading}
              id={groupAnchor(group.heading)}
              className="mt-12 scroll-mt-24"
            >
              <h2 className="text-xl font-bold tracking-tight text-slate-900">
                {group.heading}
              </h2>
              <div className="mt-4 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                {group.items.map((item) => (
                  <a
                    key={item.slug}
                    href={versionHref(ver, item.slug, base, latest)}
                    className="group relative overflow-hidden rounded-lg border border-slate-200 bg-card p-5 shadow-sm transition-shadow hover:shadow-md"
                  >
                    <div
                      className="pointer-events-none absolute -top-3 -right-3 h-20 w-20 text-slate-100 transition-colors group-hover:text-emerald-100 dark:text-white/5"
                      aria-hidden="true"
                    >
                      {iconFor(item.slug)}
                    </div>
                    <h3 className="relative text-sm font-semibold text-slate-900">
                      {item.title}
                    </h3>
                    <p className="relative mt-1 text-sm text-slate-500">
                      {item.description}
                    </p>
                    <span className="relative mt-3 inline-flex items-center gap-1 text-sm font-medium text-emerald-600">
                      Read more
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
                        <path d="M5 12h14" />
                        <path d="m12 5 7 7-7 7" />
                      </svg>
                    </span>
                  </a>
                ))}
              </div>
            </section>
          ))}
        </div>
        {/* Same right rail as article pages: jump links to the sections above, then the CTA. */}
        <aside className="hidden xl:col-span-4 xl:block">
          <div className="space-y-6 xl:sticky xl:top-24">
            <nav aria-label="On this page">
              <p className="mb-2 px-2 text-xs font-semibold tracking-wider text-slate-500 uppercase">
                On this page
              </p>
              <ul className="space-y-0.5 text-sm">
                {groups.map((group) => (
                  <li key={group.heading}>
                    <a
                      href={`#${groupAnchor(group.heading)}`}
                      className="block rounded px-2 py-1 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
                    >
                      {group.heading}
                    </a>
                  </li>
                ))}
              </ul>
            </nav>
            <DocsCta className="xl:max-w-64" />
          </div>
        </aside>
      </div>
    </>
  );
}

export default async function Page(props: PageProps<"/[[...slug]]">) {
  const params = await props.params;
  const { version, rest } = splitVersion(params.slug);
  const versions = await getVersions();
  const latest = versions[0] ?? "";
  if (version && !versions.slice(1).includes(version)) notFound();
  // Version picker: latest plus releases with a captured snapshot (as in layout.tsx);
  // only those get prerendered routes (generateStaticParams).
  const offered = versions.filter((v, i) => i === 0 || getVersionSource(v));
  const slugPath = (rest ?? []).join("/");
  const base = process.env.NEXT_BASE_PATH ?? "";

  const versionSource = version ? getVersionSource(version) : source;
  // Every docs home (latest and each snapshot) gets the landing layout.
  if (slugPath === "" || slugPath === "index") {
    if (!version) return <Landing latest={latest} />;
    if (versionSource)
      return (
        <Landing latest={latest} version={version} snapshot={versionSource} />
      );
  }

  const pageTitle =
    ALL_DOCS.find((d) => d.slug === slugPath)?.title ?? slugPath;
  if (version && !versionSource) {
    return (
      <SnapshotNotice
        kind="missing-snapshot"
        version={version}
        versions={offered}
        latestHref={versionHref(latest, slugPath, base, latest)}
        pageTitle={pageTitle}
      />
    );
  }
  const activeSource = versionSource ?? source;
  const page = activeSource.getPage(rest);
  if (!page) {
    if (version) {
      return (
        <SnapshotNotice
          kind="not-in-version"
          version={version}
          versions={offered}
          latestHref={versionHref(latest, slugPath, base, latest)}
          pageTitle={pageTitle}
        />
      );
    }
    notFound();
  }

  const { body: MDX, toc } = await page.data.load();
  const RelativeLink = createRelativeLink(activeSource, page);
  const latestHref = versionHref(latest, slugPath, base, latest);
  const idx = ALL_DOCS.findIndex((d) => d.slug === slugPath);
  const prev = idx > 0 ? ALL_DOCS[idx - 1] : undefined;
  const next =
    idx >= 0 && idx < ALL_DOCS.length - 1 ? ALL_DOCS[idx + 1] : undefined;
  const ver = version ?? latest;
  const headings = (toc ?? []).filter((t) => t.depth <= 3);

  const url = pageUrl(slugPath);
  const jsonLd = version
    ? null
    : {
        "@context": "https://schema.org",
        "@graph": [
          {
            "@type": "TechArticle",
            headline: page.data.title,
            description: page.data.description,
            url,
            inLanguage: "en",
            ...(page.data.lastModified && {
              dateModified: page.data.lastModified.toISOString(),
            }),
            isPartOf: {
              "@type": "WebSite",
              name: SITE_NAME,
              url: `${SITE_URL}/`,
            },
          },
          {
            "@type": "BreadcrumbList",
            itemListElement: [
              {
                "@type": "ListItem",
                position: 1,
                name: "Docs",
                item: `${SITE_URL}/`,
              },
              {
                "@type": "ListItem",
                position: 2,
                name: page.data.title,
                item: url,
              },
            ],
          },
          ...((faq) =>
            faq.length ? [{ "@type": "FAQPage", mainEntity: faq }] : [])(
            faqFrom(await page.data.getText("processed")),
          ),
        ],
      };

  return (
    <article>
      {jsonLd && <JsonLd data={jsonLd} />}
      {version && <VersionBanner version={version} latestHref={latestHref} />}
      <div className="mb-8 border-b border-slate-100 pb-6">
        <nav aria-label="Breadcrumb">
          <ol className="flex items-center gap-1.5 text-xs text-slate-500">
            <li>
              <a href={versionHref(ver, "", base, latest)} className="hover:text-slate-900">
                Docs
              </a>
            </li>
            <li aria-hidden="true">/</li>
            <li className="inline-flex items-center rounded-md border border-slate-200 bg-card px-2 py-0.5 font-medium text-slate-600">
              {groupOf(slugPath)}
            </li>
          </ol>
        </nav>
        {/* Same 12-column grid as the body below, so the title and description end where the article text does. */}
        <div className="xl:grid xl:grid-cols-12 xl:gap-8">
          <div className="xl:col-span-8">
            <h1 className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
              {page.data.title}
            </h1>
            {page.data.description && (
              <p className="mt-2 text-lg text-slate-600">
                {page.data.description}
              </p>
            )}
          </div>
        </div>
      </div>
      <div className="grid grid-cols-1 gap-8 xl:grid-cols-12">
        <div className="min-w-0 xl:col-span-8">
          <DocsBody>
            <MDX
              components={getMDXComponents({
                a: (props) => (
                  // Snapshot content links to latest slugs ("/cloud/sync/"); keep them in its version.
                  <RelativeLink {...props} href={version && props.href ? keepVersion(props.href, `/v${version}/`) : props.href} />
                ),
                Glossary: () => <Glossary version={version ?? undefined} />,
              })}
            />
          </DocsBody>
          {(prev || next) && (
            <nav
              className="mt-12 flex items-center justify-between gap-4 border-t border-slate-200 pt-6 text-sm"
              aria-label="Pagination"
            >
              {prev ? (
                <a
                  href={versionHref(ver, prev.slug, base, latest)}
                  className="flex flex-col items-end gap-1 rounded-lg border border-slate-200 px-4 py-3 hover:border-slate-300 hover:bg-slate-50"
                >
                  <span className="font-mono text-[10px] tracking-wide text-slate-400 uppercase">
                    Previous
                  </span>
                  <span className="flex items-center gap-2">
                    <svg
                      className="h-4 w-4 text-slate-400"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2.2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <path d="m15 18-6-6 6-6" />
                    </svg>
                    <span className="font-medium text-slate-900">
                      {prev.title}
                    </span>
                  </span>
                </a>
              ) : (
                <span />
              )}
              {next && (
                <a
                  href={versionHref(ver, next.slug, base, latest)}
                  className="flex flex-col items-start gap-1 rounded-lg border border-slate-200 px-4 py-3 hover:border-slate-300 hover:bg-slate-50"
                >
                  <span className="font-mono text-[10px] tracking-wide text-slate-400 uppercase">
                    Next
                  </span>
                  <span className="flex items-center gap-2">
                    <span className="font-medium text-slate-900">
                      {next.title}
                    </span>
                    <svg
                      className="h-4 w-4 text-slate-400"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2.2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <path d="m9 18 6-6-6-6" />
                    </svg>
                  </span>
                </a>
              )}
            </nav>
          )}
        </div>
        <aside className="hidden xl:col-span-4 xl:block">
          <div className="space-y-6 lg:sticky lg:top-24">
            {headings.length > 0 && (
              <nav aria-label="On this page">
                <p className="mb-2 px-2 text-xs font-semibold tracking-wider text-slate-500 uppercase">
                  On this page
                </p>
                <ul className="space-y-0.5 text-sm">
                  {headings.map((h) => (
                    <li
                      key={h.url}
                      style={{ paddingLeft: `${(h.depth - 2) * 12}px` }}
                    >
                      <a
                        href={h.url}
                        className="block rounded px-2 py-1 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
                      >
                        {h.title as ReactNode}
                      </a>
                    </li>
                  ))}
                </ul>
              </nav>
            )}
            <DocsCta className="lg:max-w-64" />
          </div>
        </aside>
      </div>
    </article>
  );
}

// Only the paths generateStaticParams lists exist (static export). In `next dev`, any other path (an old
// /docs/... link, a typo) is then a plain 404 instead of a "missing param" 500.
export const dynamicParams = false;

export async function generateStaticParams() {
  const base = source.generateParams();
  const versions = await getVersions();
  const out = base.map((p) => ({ slug: p.slug ?? [] }));
  for (const v of versions.slice(1)) {
    // Only releases with a captured snapshot get routes (static export: any
    // other /v<version>/ path is a 404, not a stub). Every latest slug gets a
    // route under each such version (rendering the snapshot, or an honest
    // notice when the page did not exist yet), plus any pages that existed in
    // that snapshot but were later removed.
    const snapshot = getVersionSource(v);
    if (!snapshot) continue;
    const union = new Map<string, string[]>();
    const snapshotParams = snapshot.generateParams();
    for (const p of [...base, ...snapshotParams]) {
      const slug = p.slug ?? [];
      union.set(slug.join("/"), slug);
    }
    for (const slug of union.values()) out.push({ slug: [`v${v}`, ...slug] });
  }
  return out;
}

export async function generateMetadata(
  props: PageProps<"/[[...slug]]">,
): Promise<Metadata> {
  const params = await props.params;
  const { version, rest } = splitVersion(params.slug);
  if (version && !(await getVersions()).slice(1).includes(version)) notFound();
  const slug = (rest ?? []).join("/");
  const page = source.getPage(rest);
  if (!page) {
    // A snapshot page that no longer exists in latest has nothing to
    // canonicalize to: keep it reachable but out of the index.
    const old = version ? getVersionSource(version)?.getPage(rest) : undefined;
    if (!old) notFound();
    return {
      title: `${old.data.title} (v${version})`,
      description: old.data.description,
      robots: { index: false },
    };
  }

  const isIndex = slug === "";
  // The index title is the site name; the template would repeat it.
  const title = isIndex
    ? page.data.title
    : version
      ? `${page.data.title} (v${version})`
      : page.data.title;
  const fullTitle = isIndex ? title : `${title} · ${SITE_NAME}`;
  const description = page.data.description;
  // Versioned snapshots canonicalize to the latest page.
  const url = pageUrl(slug);
  return {
    title: { absolute: fullTitle },
    description,
    alternates: {
      canonical: url,
      types: { "text/markdown": `${SITE_URL}${mdPath(slug)}` },
    },
    openGraph: {
      type: isIndex ? "website" : "article",
      siteName: SITE_NAME,
      title: fullTitle,
      description,
      url,
      images: ["/og-image.png"],
    },
    twitter: {
      card: "summary_large_image",
      title: fullTitle,
      description,
      images: ["/og-image.png"],
    },
  };
}
