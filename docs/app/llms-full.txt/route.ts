import { ALL_DOCS } from "@/lib/docs";
import { source } from "@/lib/source";
import { getLLMText } from "@/lib/seo";

export const dynamic = "force-static";

export async function GET() {
  const pages = ALL_DOCS.flatMap((d) => source.getPage(d.slug.split("/")) ?? []);
  const text = await Promise.all(pages.map(getLLMText));
  return new Response(text.join("\n---\n\n"), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
}
