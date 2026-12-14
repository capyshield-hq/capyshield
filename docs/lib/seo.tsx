import { source } from "./source";
import { glossaryMarkdown } from "./glossary";
import { CURRENT } from "./releases";

/** Canonical origin. The GitHub Pages mirror also points here (no duplicate content). */
export const SITE_URL = (process.env.SITE_URL ?? "https://docs.capyshield.com").replace(/\/$/, "");
export const SITE_NAME = "CapyShield Docs";
export const VERSION = CURRENT; // workspace version from ../Cargo.toml

type Page = NonNullable<ReturnType<typeof source.getPage>>;

/** Absolute canonical URL for a latest-docs slug ("" = landing). trailingSlash: true. */
export const pageUrl = (slug: string) => `${SITE_URL}/${slug ? `${slug}/` : ""}`;

/** Raw-markdown twin of a page, for answer engines. */
export const mdPath = (slug: string) => `/llms/${slug || "index"}.md`;

export async function getLLMText(page: Page) {
  const slug = page.slugs.join("/");
  const body = (await page.data.getText("processed"))
    .replace("<Glossary />", glossaryMarkdown(SITE_URL))
    // MDX asset paths are basePath expressions; emit absolute URLs and plain images.
    .replace(/\{`\$\{process\.env\.NEXT_BASE_PATH \?\? ''\}([^`]*)`\}/g, `"${SITE_URL}$1"`)
    .replace(/<img [^>]*src="([^"]*)"[^>]*alt="([^"]*)"[^>]*\/>/g, "![$2]($1)")
    // Site-relative links (already trailing-slashed in MDX) resolve against the canonical origin.
    .replace(/\]\((\/(?!\/)[^)]*)\)/g, `](${SITE_URL}$1)`);
  return `# ${page.data.title}\n\n> ${page.data.description}\n\nSource: ${pageUrl(slug)}\n\n${body.trim()}\n`;
}

/** JSON-LD script; `<` is escaped so content can't close the tag. */
export function JsonLd({ data }: { data: object }) {
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, "\\u003c") }}
    />
  );
}
