import type { ReactNode } from "react";
import { ALL_DOCS, DOC_GROUPS } from "@/lib/docs";
import { getVersions } from "@/lib/releases";
import { VERSION_SOURCES } from "@/lib/version-sources";
import { DocsShell } from "@/components/docs-shell";
import { DocsFooter } from "@/components/docs-footer";

export default async function Layout({ children }: { children: ReactNode }) {
  // Offer only releases with a captured docs snapshot (plus latest); older
  // tags predate the docs site and would all land on a "no snapshot" notice.
  const versions = (await getVersions()).filter(
    (v, i) => i === 0 || v in VERSION_SOURCES,
  );
  return (
    <DocsShell
      groups={DOC_GROUPS}
      searchIndex={ALL_DOCS}
      versions={versions}
      // In the sidebar-offset column, after <main>: the footer's edges match the header's. Build year from the server
      // so static HTML and hydration agree.
      footer={<DocsFooter year={new Date().getFullYear()} />}
    >
      {children}
    </DocsShell>
  );
}
