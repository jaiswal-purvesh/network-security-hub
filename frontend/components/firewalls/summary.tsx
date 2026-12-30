import Link from "next/link";
import type { ReactNode } from "react";

import { StatusBadge } from "@/components/ui/badge";
import { FigureStrip, Panel, type Figure } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { FirewallSummary } from "@/lib/api/client";

const LINK = "text-sm font-medium text-petrol hover:underline";
const day = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });

/** Said wherever data from the simulator appears, in words and not only in colour. */
export function SimulatedNotice({ count, total, what = "firewalls" }: { count: number; total: number; what?: string }) {
  if (!count) return null;
  return (
    <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark">
      <strong className="font-semibold">Simulated data.</strong>{" "}
      {count === total ? `These ${what} come` : `${count} of these ${total} ${what} come`} from the built-in simulator, not from a real system.
    </p>
  );
}

const linked = (href: string, value: ReactNode) => <Link href={href} className="hover:text-petrol hover:underline">{value}</Link>;

export function FirewallFigures({ summary: s }: { summary: FirewallSummary }) {
  const figures: Figure[] = [
    { label: "Firewalls", value: linked("/firewalls", s.total), note: `${s.connected} connected` },
    { label: "Disconnected", value: linked("/firewalls?state=disconnected", s.disconnected) },
    { label: "Critical health", value: linked("/firewalls?state=critical", s.critical), note: `${s.warning} more with a warning` },
    { label: "Policy out of sync", value: linked("/firewalls?state=out_of_sync", s.out_of_sync), note: "With Panorama" },
  ];
  return <FigureStrip figures={figures} />;
}

export function FirewallPanel({ summary, canRegister }: { summary: FirewallSummary; canRegister: boolean }) {
  if (summary.total === 0) {
    return (
      <Panel title="Firewall security" action={canRegister ? <Link href="/administration/integrations" className={LINK}>Register a system</Link> : undefined}>
        <EmptyState title="No firewall data yet">Firewalls appear here after the first synchronisation with a Panorama or a standalone firewall.</EmptyState>
      </Panel>
    );
  }
  return (
    <Panel title="Firewall security" action={<Link href="/firewalls" className={LINK}>Open Firewall Management</Link>}>
      <div className="space-y-4">
        <SimulatedNotice count={summary.simulated} total={summary.total} />
        <FirewallFigures summary={summary} />
        <ReleaseTable summary={summary} />
      </div>
    </Panel>
  );
}

function ReleaseTable({ summary }: { summary: FirewallSummary }) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="PAN-OS releases">
      <table className="w-full text-left text-sm">
        <caption className="pb-1.5 text-left font-semibold">PAN-OS releases in use</caption>
        <thead className="border-b border-line text-muted">
          <tr>{["Release", "Firewalls", "Vendor support", "Ends on"].map((h) => <th key={h} scope="col" className="py-1.5 pr-4 font-medium whitespace-nowrap">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-line">
          {summary.releases.map((r) => (
            <tr key={r.release}>
              <th scope="row" className="py-1.5 pr-4 font-medium">{r.release}</th>
              <td className="py-1.5 pr-4 tabular-nums">{r.count}</td>
              <td className="py-1.5 pr-4"><StatusBadge status={r.support} /></td>
              <td className="py-1.5 pr-4 whitespace-nowrap">{r.ends_on ? day.format(new Date(r.ends_on)) : "Not known"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
