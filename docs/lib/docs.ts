import { source } from "./source";
import rootMeta from "@/content/docs/meta.json";
import cliMeta from "@/content/docs/commands/meta.json";
import cloudMeta from "@/content/docs/cloud/meta.json";

export interface DocItem {
  slug: string;
  title: string;
  description: string;
}

export interface DocGroup {
  heading: string;
  items: DocItem[];
}

// Order comes from the meta.json files; this only decides the group headings.
const GETTING_STARTED = ["why", "quickstart", "installation", "local-development"];
const GUIDES = rootMeta.pages.filter(
  (p) => p !== "index" && p !== "commands" && p !== "cloud" && !GETTING_STARTED.includes(p),
);
const CLI_ORDER = cliMeta.pages;

export function groupOf(slug: string): string {
  if (slug.startsWith("commands/")) return "CLI";
  if (slug.startsWith("cloud/")) return "Cloud";
  return GETTING_STARTED.includes(slug) ? "Getting started" : "Guides";
}

const pages: DocItem[] = source
  .getPages()
  .map((p) => ({
    slug: p.slugs.join("/"),
    title: String(p.data.title ?? ""),
    description: String(p.data.description ?? ""),
  }))
  .filter((p) => p.slug !== "" && p.slug !== "index");

function byLeafOrder(order: string[]) {
  return (a: DocItem, b: DocItem) =>
    order.indexOf(a.slug.split("/").pop() as string) -
    order.indexOf(b.slug.split("/").pop() as string);
}

export const DOC_GROUPS: DocGroup[] = [
  {
    heading: "Getting started",
    items: pages.filter((p) => GETTING_STARTED.includes(p.slug)).sort(byLeafOrder(rootMeta.pages)),
  },
  { heading: "Guides", items: pages.filter((p) => GUIDES.includes(p.slug)).sort(byLeafOrder(rootMeta.pages)) },
  {
    heading: "CLI",
    items: pages.filter((p) => p.slug.startsWith("commands/")).sort(byLeafOrder(CLI_ORDER)),
  },
  {
    heading: "Cloud",
    items: pages.filter((p) => p.slug.startsWith("cloud/")).sort(byLeafOrder(cloudMeta.pages)),
  },
];

/** Reading order across groups (sidebar order), for prev/next and search. */
export const ALL_DOCS: DocItem[] = DOC_GROUPS.flatMap((g) => g.items);
