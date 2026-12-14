"use client";

import { useEffect, useId, useState, type ReactNode } from "react";
import { GLOSSARY, isExternal, type TermId } from "@/lib/glossary";

const base = process.env.NEXT_BASE_PATH ?? "";

/**
 * A jargon word with a plain-English toggletip. CSS shows it on hover and
 * keyboard focus; the tiny bit of state handles tap (mobile) and Escape.
 */
export function Term({ id, children }: { id: TermId; children?: ReactNode }) {
  const entry = GLOSSARY[id];
  const tipId = useId();
  // open: pinned by tap/click. dismissed: Escape hides hover/focus until leave.
  const [open, setOpen] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [hovered, setHovered] = useState(false);
  const external = isExternal(entry.href);

  // WCAG 1.4.13: Escape dismisses a hover/tap-shown tip even when focus is elsewhere.
  useEffect(() => {
    if (!(hovered || open) || dismissed) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        setDismissed(true);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [hovered, open, dismissed]);

  return (
    <span
      className="term group/term relative inline"
      data-open={open || undefined}
      data-dismissed={dismissed || undefined}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setOpen(false);
          setDismissed(true);
        }
      }}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => {
        setHovered(false);
        setDismissed(false);
      }}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
          setOpen(false);
          setDismissed(false);
        }
      }}
    >
      <button
        type="button"
        aria-describedby={tipId}
        aria-expanded={open}
        onClick={() => {
          // Closing must also beat :focus-within, which a tap leaves behind.
          setDismissed(open);
          setOpen(!open);
        }}
        className="cursor-help underline decoration-slate-400 decoration-dotted underline-offset-4 hover:decoration-emerald-600 focus-visible:rounded-sm focus-visible:outline-2 focus-visible:outline-emerald-600"
      >
        {children ?? entry.term}
      </button>
      <span
        role="tooltip"
        id={tipId}
        className="term-tip invisible absolute top-full left-0 z-50 w-72 pt-2 opacity-0 transition-opacity max-sm:fixed max-sm:inset-x-4 max-sm:top-auto max-sm:bottom-4 max-sm:w-auto max-sm:pt-0"
      >
        <span className="block rounded-lg border border-slate-200 bg-popover p-3 text-[13px] leading-relaxed font-normal text-popover-foreground shadow-lg">
          <span className="block font-semibold">{entry.term}</span>
          <span className="mt-1 block text-slate-600">{entry.definition}</span>
          <span className="mt-2 flex gap-3 text-xs font-medium">
            <a
              href={external ? entry.href : `${base}${entry.href}`}
              {...(external && { target: "_blank", rel: "noopener noreferrer" })}
              className="inline-flex items-center gap-1 text-emerald-700 underline underline-offset-2"
            >
              Learn more
              {/* global.css appends ↗ to target=_blank links */}
              {external && <span className="sr-only">(opens in new tab)</span>}
            </a>
            <a href={`${base}/glossary/`} className="text-slate-500 underline underline-offset-2">
              See all terms
            </a>
          </span>
        </span>
      </span>
    </span>
  );
}
