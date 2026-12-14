/** Brand lockup: mark + wordmark + emerald label. */
export function Logo() {
  const base = process.env.NEXT_BASE_PATH ?? "";
  return (
    <span className="flex items-center gap-2.5 font-medium tracking-tight text-slate-900">
      {/* eslint-disable-next-line @next/next/no-img-element -- tiny brand mark, static export */}
      <img src={`${base}/assets/mark.png`} alt="" width={32} height={32} className="h-8 w-8" />
      <span className="flex flex-col">
        <span className="text-base font-bold leading-tight">CapyShield</span>
        <span className="text-[11px] font-medium uppercase leading-none tracking-wider text-emerald-700">Documentation</span>
      </span>
    </span>
  );
}
