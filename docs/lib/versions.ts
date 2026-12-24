// Pure version-routing helpers. The release list itself is fetched at build
// time from the GitHub Releases API (lib/releases.ts) and passed in as props;
// the dropdown renders at most MAX_VERSION_ITEMS entries.
export const MAX_VERSION_ITEMS = 100;

const VERSION_SEG = /^v\d+\.\d+\.\d+$/;

/** Latest version is unversioned (`/<slug>/`); older releases live under `/v<version>/<slug>/` (trailingSlash). */
export function versionHref(version: string, slugPath: string, base = "", latest = ""): string {
  const seg = version === latest ? "" : `v${version}/`;
  return `${base}/${seg}${slugPath ? `${slugPath}/` : ""}`;
}

/**
 * Swap the version segment of a pathname, keeping the current page slug.
 * `pathname` is basePath-free (usePathname); router.push re-adds basePath.
 */
export function retargetVersion(pathname: string, version: string, latest = ""): string {
  const segs = pathname.split("/").filter(Boolean);
  if (VERSION_SEG.test(segs[0] ?? "")) segs.shift();
  return versionHref(version, segs.join("/"), "", latest);
}

/** Version encoded in a basePath-free pathname; latest when unversioned. */
export function versionFromPath(pathname: string, latest = ""): string {
  const m = pathname.match(/^\/v(\d+\.\d+\.\d+)(?:\/|$)/);
  return m ? m[1] : latest;
}

/**
 * Keep a root-relative href (latest slug, e.g. a glossary or in-content link) inside the
 * version of `pathname`; latest pages, external links and already-versioned hrefs are unchanged.
 */
export function keepVersion(href: string, pathname: string): string {
  const m = pathname.match(/^\/(v\d+\.\d+\.\d+)(?:\/|$)/);
  if (!m || !href.startsWith("/") || href.startsWith("//")) return href;
  return VERSION_SEG.test(href.split("/")[1] ?? "") ? href : `/${m[1]}${href}`;
}
