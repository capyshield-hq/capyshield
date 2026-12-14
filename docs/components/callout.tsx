import type { ReactNode } from "react";

// Same anatomy as the docs.capyshield.com alert: one bordered, tinted box with a leading icon (no inner accent bar).
// dark.css remaps these colour scales, so the light classes also work in dark mode.
const STYLES = {
  info: { box: "border-sky-200 bg-sky-50", icon: "text-sky-600", d: "M12 16v-4M12 8h.01" },
  plain: { box: "border-emerald-200 bg-emerald-50", icon: "text-emerald-600", d: "M12 16v-4M12 8h.01" },
  warn: { box: "border-amber-200 bg-amber-50", icon: "text-amber-600", d: "M12 8v4M12 16h.01" },
  error: { box: "border-rose-200 bg-rose-50", icon: "text-rose-600", d: "M12 8v4M12 16h.01" },
} as const;

type Kind = keyof typeof STYLES | "warning" | "success" | "idea";

export function Callout({ type = "info", title, children }: { type?: Kind; title?: ReactNode; children: ReactNode }) {
  // "In plain terms" boxes read as friendly explanations, so they take the brand green instead of info blue.
  const kind = title === "In plain terms" ? "plain" : type === "warning" ? "warn" : type === "success" || type === "idea" ? "plain" : type;
  const s = STYLES[kind];
  return (
    <div
      role="note"
      className={`not-prose my-6 flex gap-3 rounded-lg border px-3.5 py-3 text-sm leading-relaxed text-slate-800 ${s.box}`}
    >
      <svg
        className={`mt-0.5 size-4 shrink-0 ${s.icon}`}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="10" />
        <path d={s.d} />
      </svg>
      <div className="min-w-0 flex-1 [&_p]:m-0 [&_p+p]:mt-2">
        {title && <p className="mb-1 font-semibold text-slate-900">{title}</p>}
        {children}
      </div>
    </div>
  );
}
