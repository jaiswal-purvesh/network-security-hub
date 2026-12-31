"use client";

import { useId, useState } from "react";

const W = 480, H = 140, LEFT = 44, RIGHT = 10, TOP = 10, BOTTOM = 24;
const DAY = 86_400_000;
const short = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const label = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", timeZone: "UTC" });

/** The next round number, so that the axis ends on something readable. */
export function niceMax(value: number): number {
  if (value <= 4) return 4;
  const step = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 4, 5, 10].map((m) => m * step).find((m) => m >= value)!;
}

/** One number per day. Bars for amounts of a day, a line for a level. Starts at zero. */
export function CountChart({ title, points, kind, unit, max }: { title: string; points: { day: string; value: number }[]; kind: "bar" | "line"; unit?: string; max?: number }) {
  const id = useId();
  const [active, setActive] = useState<number | null>(null);
  const at = points.map((p) => Date.parse(p.day));
  const to = at.at(-1) ?? 0;
  // At least two weeks wide, so the first days do not look like a long history.
  const from = Math.min(at[0] ?? 0, to - 13 * DAY);
  const top = max ?? niceMax(Math.max(0, ...points.map((p) => p.value)));
  const slot = (W - LEFT - RIGHT) / ((to - from) / DAY + 1);
  const x = (t: number) => LEFT + ((t - from) / DAY + 0.5) * slot;
  const y = (v: number) => TOP + (1 - v / top) * (H - TOP - BOTTOM);
  const shown = points[active ?? points.length - 1];
  const pick = (clientX: number, box: DOMRect) => {
    const px = ((clientX - box.left) / box.width) * W;
    let best = 0;
    at.forEach((t, i) => { if (Math.abs(x(t) - px) < Math.abs(x(at[best]!) - px)) best = i; });
    setActive(best);
  };
  return (
    <figure aria-labelledby={id} className="min-w-0">
      <figcaption id={id} className="flex items-baseline justify-between gap-3">
        <span className="font-medium">{title}</span>
        <span className="text-sm text-muted tabular-nums">{shown ? <><strong className="text-ink">{shown.value.toLocaleString()}</strong>{unit && ` ${unit}`} on {label.format(Date.parse(shown.day))}</> : "No data yet"}</span>
      </figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" className="mt-1 w-full touch-pan-y" tabIndex={points.length ? 0 : undefined}
        aria-label={shown ? `${title}: ${points.length} days, latest ${points.at(-1)!.value}` : `${title}, no data yet`}
        onPointerMove={(e) => points.length && pick(e.clientX, e.currentTarget.getBoundingClientRect())} onPointerLeave={() => setActive(null)} onBlur={() => setActive(null)}
        onKeyDown={(e) => {
          if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
          e.preventDefault();
          setActive(Math.max(0, Math.min(points.length - 1, (active ?? points.length - 1) + (e.key === "ArrowLeft" ? -1 : 1))));
        }}>
        {[0, top / 2, top].map((v) => (
          <g key={v}><line x1={LEFT} x2={W - RIGHT} y1={y(v)} y2={y(v)} className="stroke-line" /><text x={LEFT - 6} y={y(v) + 4} textAnchor="end" className="fill-muted text-[11px]">{short.format(v)}</text></g>
        ))}
        {points.length > 0 && [from, to].map((t, i) => <text key={i} x={i ? W - RIGHT : LEFT} y={H - 6} textAnchor={i ? "end" : "start"} className="fill-muted text-[11px]">{label.format(t)}</text>)}
        {kind === "bar" ? points.map((p, i) => p.value > 0 && (
          <rect key={p.day} x={x(at[i]!) - Math.min(12, slot * 0.38)} width={Math.min(24, slot * 0.76)} y={Math.min(y(p.value), y(0) - 2)} height={Math.max(2, y(0) - y(p.value))} rx={Math.min(3, slot * 0.2)} className={i === active ? "fill-petrol-dark" : "fill-petrol"} />
        )) : (
          <>
            {points.length > 1 && <polyline points={points.map((p, i) => `${x(at[i]!)},${y(p.value)}`).join(" ")} fill="none" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" className="stroke-petrol" />}
            {shown && <circle cx={x(Date.parse(shown.day))} cy={y(shown.value)} r={4} strokeWidth={2} className="fill-petrol stroke-surface" />}
          </>
        )}
      </svg>
    </figure>
  );
}
