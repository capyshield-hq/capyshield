import { notFound } from "next/navigation";
import { source } from "@/lib/source";
import { getLLMText } from "@/lib/seo";

export const dynamic = "force-static";
export const dynamicParams = false;

// /llms/<slug>.md: the page as clean Markdown for answer engines.
export async function GET(_req: Request, { params }: RouteContext<"/llms/[...slug]">) {
  const slug = (await params).slug.join("/").replace(/\.md$/, "");
  const page = source.getPage(slug === "index" ? [] : slug.split("/"));
  if (!page) notFound();
  return new Response(await getLLMText(page), {
    headers: { "Content-Type": "text/markdown; charset=utf-8" },
  });
}

export function generateStaticParams() {
  return source.getPages().map((p) => {
    const slugs = p.slugs.length ? [...p.slugs] : ["index"];
    slugs[slugs.length - 1] += ".md";
    return { slug: slugs };
  });
}
