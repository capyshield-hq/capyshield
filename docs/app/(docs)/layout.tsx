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
    <>
      <DocsShell groups={DOC_GROUPS} searchIndex={ALL_DOCS} versions={versions}>
        {children}
      </DocsShell>
      {/* Outside the shell's centered <main>, so its background spans the window. Build year from the server so
          static HTML and hydration agree. */}
      <DocsFooter year={new Date().getFullYear()} />
    </>
  );
}
