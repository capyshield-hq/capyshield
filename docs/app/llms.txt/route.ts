import { DOC_GROUPS } from "@/lib/docs";
import { SITE_URL, mdPath } from "@/lib/seo";

export const dynamic = "force-static";

// llmstxt.org format, generated from the same groups as the sidebar.
export function GET() {
  const sections = DOC_GROUPS.map(
    (g) =>
      `## ${g.heading}\n\n` +
      g.items.map((d) => `- [${d.title}](${SITE_URL}${mdPath(d.slug)}): ${d.description}`).join("\n"),
  );
  const body = [
    "# CapyShield",
    "> CapyShield is a free, open-source (Apache-2.0) security CLI: one self-contained Rust binary for Linux and macOS with an egress guard for builds and AI agents, secret scanning, CVE reachability triage (OpenVEX), and offline audits of GitHub Actions, containers, Kubernetes, MCP configs and auto-run files (agent hooks, folder-open tasks, install scripts). It runs locally, with no account and no telemetry.",
    `Start with \`capyshield scan my-app/\`. Full docs in one file: ${SITE_URL}/llms-full.txt`,
    ...sections,
  ].join("\n\n");
  return new Response(body + "\n", { headers: { "Content-Type": "text/plain; charset=utf-8" } });
}
