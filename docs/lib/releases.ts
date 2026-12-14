import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { MAX_VERSION_ITEMS } from "./versions";

const REPO = "capyshield-hq/capyshield";
const SEMVER = /^v(\d+\.\d+\.\d+)$/;

let cache: Promise<string[]> | undefined;

/**
 * Release versions, newest first, fetched from the GitHub Releases API at
 * build time (the site is a static export, so this runs during `next build`
 * and the result is baked into the pages). Server-only: never import from a
 * client component.
 */
export function getVersions(): Promise<string[]> {
  cache ??= fetchVersions().then((released) => [CURRENT, ...released.filter((v) => v !== CURRENT)]);
  return cache;
}

/**
 * The version these pages document: the workspace version in the root
 * Cargo.toml (the release pipeline's source of truth). The unversioned pages
 * are built from this tree, so they are labelled with it even before the tag
 * is published.
 */
export const CURRENT = currentVersion();

function currentVersion(): string {
  const toml = readFileSync(join(process.cwd(), "..", "Cargo.toml"), "utf8");
  const m = /^\[workspace\.package\](?:(?!^\[)[\s\S])*?^version\s*=\s*"([^"]+)"/m.exec(toml);
  if (!m) throw new Error("docs: no [workspace.package] version in ../Cargo.toml");
  return m[1];
}

async function fetchVersions(): Promise<string[]> {
  try {
    const res = await fetch(`https://api.github.com/repos/${REPO}/releases?per_page=100`, {
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": "capyshield-docs",
        ...(process.env.GITHUB_TOKEN
          ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` }
          : {}),
      },
      next: { revalidate: false },
    });
    if (!res.ok) throw new Error(`GitHub releases API responded ${res.status}`);
    const data = (await res.json()) as { tag_name: string; draft: boolean; prerelease: boolean }[];
    const versions = data
      .filter((r) => !r.draft && !r.prerelease)
      .flatMap((r) => SEMVER.exec(r.tag_name)?.[1] ?? [])
      .slice(0, MAX_VERSION_ITEMS);
    if (versions.length > 0) return versions;
    throw new Error("GitHub releases API returned no releases");
  } catch (e) {
    console.warn(`capyshield-docs: falling back to git tags (${e instanceof Error ? e.message : e})`);
  }
  try {
    const tags = execSync("git tag --sort=-v:refname", { encoding: "utf8" })
      .split("\n")
      .flatMap((t) => SEMVER.exec(t.trim())?.[1] ?? [])
      .slice(0, MAX_VERSION_ITEMS);
    if (tags.length > 0) return tags;
  } catch {}
  // Offline and no tags: getVersions() still lists CURRENT.
  return [];
}
