import Link from "next/link";

import { SEVERITY_LABEL } from "@/components/ui/badge";
import { EmptyState } from "@/components/ui/states";
import type { AssessmentSummary } from "@/lib/api/client";

const LEVELS = ["critical", "high", "medium", "low", "info"] as const;
type Row = { key: string; name: string; query: string; severity: AssessmentSummary["severity"] };

/** Open findings per place and severity. Every number leads to the findings behind it. */
export function SeverityTable({ caption, first, rows }: { caption: string; first: string; rows: Row[] }) {
  if (!rows.length) return <EmptyState title="Nothing to show yet" />;
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={caption}>
      <table className="w-full text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="border-b border-line text-muted"><tr>
          <th scope="col" className="px-4 py-2 font-medium">{first}</th>
          {LEVELS.map((l) => <th key={l} scope="col" className="px-3 py-2 text-right font-medium last:pr-4">{l === "info" ? "Info" : SEVERITY_LABEL[l]}</th>)}
        </tr></thead>
        <tbody className="divide-y divide-line">
          {rows.map((r) => (
            <tr key={r.key}>
              <th scope="row" className="px-4 py-2 font-medium whitespace-nowrap">{r.query ? <Link href={`/rule-analysis/findings?status=active&${r.query}`} className="text-petrol underline-offset-4 hover:underline">{r.name}</Link> : r.name}</th>
              {LEVELS.map((l) => {
                const n = r.severity[l] ?? 0;
                return <td key={l} className="px-3 py-2 text-right tabular-nums last:pr-4">
                  {n === 0 ? <span className="text-muted">0</span> : <span className={l === "critical" ? "font-semibold text-critical" : l === "high" ? "font-semibold text-high" : undefined}>
                    {r.query ? <Link href={`/rule-analysis/findings?status=active&${r.query}&severity=${l}`} className="hover:underline">{n}</Link> : n}</span>}
                </td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
