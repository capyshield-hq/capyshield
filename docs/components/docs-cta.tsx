/** Sidebar call to action under "On this page" (ported from cloud docs-cta). */
export function DocsCta({ className = "" }: { className?: string }) {
  return (
    <div
      className={`relative overflow-hidden rounded-lg border border-emerald-200 bg-emerald-50 p-4 ${className}`}
      data-docs-cta
    >
      <svg
        className="pointer-events-none absolute -right-4 -bottom-4 size-24 text-emerald-100"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="10" />
        <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20" />
        <path d="M2 12h20" />
      </svg>
      <p className="relative text-base leading-snug font-bold text-slate-900">
        Is your website secure?
      </p>
      <p className="relative mt-1.5 text-sm leading-snug text-slate-600">
        See what attackers can find on your domain, with a fix for each issue.
      </p>
      <a
        href="https://app.capyshield.com"
        className="relative mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white shadow-sm transition hover:bg-emerald-700"
      >
        Start free
        <svg
          className="h-4 w-4"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M5 12h14" />
          <path d="m12 5 7 7-7 7" />
        </svg>
      </a>
      <p className="relative mt-2 text-xs text-slate-500">Free plan needs no card</p>
    </div>
  );
}
