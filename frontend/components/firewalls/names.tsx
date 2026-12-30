import clsx from "clsx";

/** Names or addresses one below the other. Long lists are cut, and the rest is counted. */
export function Names({ of, max = 3, negated, mono }: { of: string[]; max?: number; negated?: boolean; mono?: boolean }) {
  const rest = of.length - max;
  return (
    <span className={clsx("block", mono && "font-mono text-[0.8125rem]")} title={rest > 0 ? of.join("\n") : undefined}>
      {negated && <span className="block font-sans text-sm text-muted">Everything except</span>}
      {of.slice(0, max).map((n) => <span key={n} className="block break-words">{n === "any" ? <span className="font-sans">Any</span> : n}</span>)}
      {rest > 0 && <span className="block font-sans text-sm text-muted">and {rest} more</span>}
    </span>
  );
}
