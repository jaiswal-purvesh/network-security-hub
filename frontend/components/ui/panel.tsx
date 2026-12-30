import clsx from "clsx";
import type { ReactNode } from "react";

export function Panel({ title, action, children, flush, className }: {
  title?: string; action?: ReactNode; children: ReactNode; flush?: boolean; className?: string;
}) {
  return (
    <section className={clsx("min-w-0 rounded-lg border border-line bg-surface", className)}>
      {title && (
        <header className="flex min-h-12 items-center justify-between gap-3 border-b border-line px-4 py-2">
          <h2 className="font-semibold">{title}</h2>
          {action}
        </header>
      )}
      <div className={flush ? undefined : "p-4"}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        <h1 className="text-[1.625rem] leading-tight font-semibold tracking-[-0.01em]">{title}</h1>
        {description && <p className="mt-1 max-w-[70ch] text-muted">{description}</p>}
      </div>
      {action}
    </div>
  );
}

export type Figure = { label: string; value: ReactNode; note?: string };

/** Related numbers in one frame, separated by rules. */
export function FigureStrip({ figures }: { figures: Figure[] }) {
  return (
    <dl className="grid overflow-hidden rounded-lg border border-line bg-line gap-px sm:grid-cols-2 xl:grid-cols-4">
      {figures.map((f) => (
        <div key={f.label} className="flex flex-col bg-surface px-4 py-3.5">
          <dt className="text-sm text-muted">{f.label}</dt>
          <dd className="mt-1 text-[1.75rem] leading-none font-semibold tabular-nums">{f.value}</dd>
          {f.note && <dd className="mt-2 text-sm text-muted">{f.note}</dd>}
        </div>
      ))}
    </dl>
  );
}
