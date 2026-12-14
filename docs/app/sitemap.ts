import type { MetadataRoute } from "next";
import { source } from "@/lib/source";
import { pageUrl } from "@/lib/seo";

export const dynamic = "force-static";

// Latest pages only; /v<ver>/ snapshots canonicalize to these.
export default function sitemap(): MetadataRoute.Sitemap {
  return source.getPages().map((p) => {
    const slug = p.slugs.join("/");
    return { url: pageUrl(slug === "index" ? "" : slug), lastModified: p.data.lastModified };
  });
}
