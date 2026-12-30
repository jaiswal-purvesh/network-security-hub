"use client";

import { useId, useState } from "react";

export type Point = { at: number; value: number | null };

const W = 480, H = 150, LEFT = 38, RIGHT = 10, TOP = 10, BOTTOM = 24;
const y = (v: number) => TOP + (1 - v / 100) * (H - TOP - BOTTOM);

/** One percentage over time, always on a 0 to 100 scale so charts beside each other compare. */
export function PercentChart({ title, points, from, to }: { title: string; points: Point[]; from: number; to: number }) {
  const id = useId();
  const [active, setActive] = useState<number | null>(null);
  const known = points.filter((p): p is { at: number; value: number } => p.value !== null);
  const latest = known.at(-1);
  const x = (t: number) => LEFT + ((t - from) / Math.max(1, to - from)) * (W - LEFT - RIGHT);
  const time = new Intl.DateTimeFormat(undefined, to - from > 26 * 3_600_000 ? { day: "numeric", month: "short", hour: "numeric" } : { hour: "numeric", minute: "2-digit" });

  // A gap in the readings stays a gap in the line.
  const lines: { at: number; value: number }[][] = [[]];
  for (const p of points) {
    if (p.value === null) lines.push([]);
    else lines.at(-1)!.push({ at: p.at, value: p.value });
  }
  const shown = active === null ? undefined : known[active];
  const pick = (clientX: number, box: DOMRect) => {
    const t = from + (((clientX - box.left) / box.width) * W - LEFT) / (W - LEFT - RIGHT) * (to - from);
    let best = 0;
    known.forEach((p, i) => { if (Math.abs(p.at - t) < Math.abs(known[best]!.at - t)) best = i; });
    setActive(best);
  };

  return (
    <figure aria-labelledby={id} className="min-w-0">
      <figcaption id={id} className="flex items-baseline justify-between gap-3">
        <span className="font-medium">{title}</span>
        <span className="text-sm text-muted tabular-nums">
          {shown ? <><strong className="text-ink">{shown.value}%</strong> at {time.format(shown.at)}</> : latest ? <><strong className="text-ink">{latest.value}%</strong> now</> : "No readings"}
        </span>
      </figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} className="mt-1 w-full touch-pan-y" role="img" aria-label={latest ? `${title}, latest ${latest.value}%, highest ${Math.max(...known.map((p) => p.value))}%` : `${title}, no readings`}
        tabIndex={known.length ? 0 : undefined}
        onPointerMove={(e) => known.length && pick(e.clientX, e.currentTarget.getBoundingClientRect())} onPointerLeave={() => setActive(null)} onBlur={() => setActive(null)}
        onKeyDown={(e) => {
          if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
          e.preventDefault();
          const now = active ?? known.length - 1;
          setActive(Math.max(0, Math.min(known.length - 1, now + (e.key === "ArrowLeft" ? -1 : 1))));
        }}>
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line x1={LEFT} x2={W - RIGHT} y1={y(v)} y2={y(v)} className="stroke-line" />
            <text x={LEFT - 6} y={y(v) + 4} textAnchor="end" className="fill-muted text-[11px]">{v}%</text>
          </g>
        ))}
        {known.length > 0 && [from, to].map((t, i) => (
          <text key={i} x={x(t)} y={H - 6} textAnchor={i ? "end" : "start"} className="fill-muted text-[11px]">{time.format(t)}</text>
        ))}
        {lines.map((l, i) => l.length > 1 && (
          <polyline key={i} points={l.map((p) => `${x(p.at)},${y(p.value)}`).join(" ")} fill="none" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" className="stroke-petrol" />
        ))}
        {shown && <line x1={x(shown.at)} x2={x(shown.at)} y1={TOP} y2={H - BOTTOM} className="stroke-field" />}
        {(shown ?? latest) && <circle cx={x((shown ?? latest)!.at)} cy={y((shown ?? latest)!.value)} r={4} strokeWidth={2} className="fill-petrol stroke-surface" />}
      </svg>
    </figure>
  );
}
