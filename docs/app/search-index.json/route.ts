import { ALL_DOCS } from "@/lib/docs";
import { source } from "@/lib/source";
import { GLOSSARY } from "@/lib/glossary";

export const dynamic = "force-static";

export interface SearchSection {
  heading: string;
  anchor: string;
  text: string;
}
export interface SearchPage {
  url: string; // slug, no base path
  title: string;
  description: string;
  sections: SearchSection[];
}

/** structuredData keeps inline Markdown/JSX (<Term>, `code`, [links](), table pipes); index plain text. */
const plain = (s: string) =>
  s
    // JSX components and common HTML tags; keeps prose placeholders like <path>.
    .replace(/<\/?(?:[A-Z]\w*|a|br|img|code|kbd|span|div|p|strong|em)\b[^>]*>/g, "")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[`*|]|:?-{3,}:?/g, " ")
    .replace(/\s+/g, " ")
    .trim();

/** Full-text search index for the sidebar search box (latest docs only). */
export async function GET() {
  const index: SearchPage[] = await Promise.all(
    ALL_DOCS.map(async (d) => {
      const page = source.getPage(d.slug.split("/"))!;
      const { structuredData } = await page.data.load();
      const headingText = new Map(structuredData.headings.map((h) => [h.id, plain(h.content)]));
      // Group paragraphs under their heading id; "" = intro before the first heading.
      const byAnchor = new Map<string, string[]>();
      for (const h of structuredData.headings) byAnchor.set(h.id, []);
      for (const c of structuredData.contents) {
        const key = c.heading ?? "";
        if (!byAnchor.has(key)) byAnchor.set(key, []);
        byAnchor.get(key)!.push(plain(c.content));
      }
      const sections = [...byAnchor].map(([anchor, parts]) => ({
        heading: headingText.get(anchor) ?? "",
        anchor,
        text: parts.join(" "),
      }));
      // <Glossary /> is a JSX component, so its entries aren't in structuredData.
      if (d.slug === "glossary") {
        for (const [id, e] of Object.entries(GLOSSARY)) {
          sections.push({ heading: e.term, anchor: id, text: e.definition });
        }
      }
      return { url: d.slug, title: d.title, description: d.description, sections };
    }),
  );
  return Response.json(index);
}
