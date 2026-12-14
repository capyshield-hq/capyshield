import type { MetadataRoute } from "next";
import { SITE_URL } from "@/lib/seo";

export const dynamic = "force-static";

// Everyone, AI crawlers included, may read the docs. On the GitHub Pages
// mirror this file lands at /capyshield/robots.txt, which crawlers never read
// (robots.txt only counts at a host root), so the mirror relies on canonical
// tags pointing here instead.
export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      { userAgent: "*", allow: "/" },
      { userAgent: ["GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended"], allow: "/" },
    ],
    sitemap: `${SITE_URL}/sitemap.xml`,
    host: SITE_URL,
  };
}
