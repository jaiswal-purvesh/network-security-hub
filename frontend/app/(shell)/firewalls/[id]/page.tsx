"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type ReactNode } from "react";
import useSWR from "swr";

import { StatusBadge } from "@/components/ui/badge";
import { SelectField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { PercentChart } from "@/components/ui/percent-chart";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { FirewallDetail, HealthSample } from "@/lib/api/client";
import { dateTime } from "@/lib/format";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";
const day = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">{rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}</dl>;
}

export default function FirewallPage() {
  const { id } = useParams<{ id: string }>();
  const { data: f, error, mutate } = useSWR<FirewallDetail>(`/firewalls/${id}`, { refreshInterval: 60_000 });
  if (error && !f) return <ErrorState error={error} onRetry={() => mutate()} />;
  if (!f) return <p role="status" className="text-muted">Loading</p>;
  return (
    <>
      <p className="mb-2 text-sm"><Link href="/firewalls" className={LINK}>All firewalls</Link></p>
      <PageHeader title={f.hostname} description={`${f.model}, PAN-OS ${f.version}`}
        action={<div className="flex flex-wrap gap-2">{f.data_origin !== "live" && <StatusBadge status={f.data_origin} />}<StatusBadge status={f.connected ? "connected" : "disconnected"} /></div>} />
      <div className="space-y-5">
        {f.data_origin !== "live" && <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark"><strong className="font-semibold">Simulated data.</strong> This firewall does not exist.</p>}
        {f.data_origin === "live" && f.verification === "unverified" && <p className="rounded-md bg-warn-tint px-4 py-2.5 text-sm">The connector has not been verified against this system yet. Compare important values with the vendor console.</p>}
        {f.removed_at && <p className="rounded-md bg-warn-tint px-4 py-2.5 text-sm">{f.integration_name} no longer reports this firewall. It was marked as removed on {dateTime(f.removed_at)}.</p>}
        <div className="grid items-start gap-5 lg:grid-cols-2">
          <Panel title="Firewall">
            <Facts rows={[
              ["Serial number", <span key="s" className="font-mono">{f.serial}</span>],
              ["Management address", <span key="a" className="font-mono">{f.management_ip ?? "None"}</span>],
              ["High availability", f.ha_state ? <span key="h"><span className="capitalize">{f.ha_state}</span>{f.ha_peer && <>, with <Link href={`/firewalls/${f.ha_peer.id}`} className={LINK}>{f.ha_peer.hostname}</Link> ({f.ha_peer.ha_state})</>}</span> : "Not in a pair"],
              ["Vendor support", <span key="v" className="flex flex-wrap items-center gap-2"><StatusBadge status={f.support} />{f.support_ends_on && (f.support === "ended" ? "Ended" : "Until") + ` ${day.format(new Date(f.support_ends_on))}`}</span>],
              ["Managed through", f.integration_name],
              ["Last seen", dateTime(f.last_seen_at)],
              ["First seen", dateTime(f.first_seen_at)],
            ]} />
          </Panel>
          <Panel title="Device groups" flush>
            {f.device_groups.length === 0 ? <EmptyState title="Not in a device group">Panorama pushes no rules to this firewall.</EmptyState> : (
              <ul className="divide-y divide-line text-sm">
                {f.device_groups.map((g) => (
                  <li key={g.scope_id + g.vsys} className="flex items-center justify-between gap-4 px-4 py-2.5">
                    <span><Link href={`/firewalls?scope=${g.scope_id}`} className={LINK}>{g.name}</Link>{g.name !== g.vsys && <span className="text-muted"> on {g.vsys}</span>}</span>
                    <StatusBadge status={g.policy_status} />
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
        <Health firewall={f} />
        <Panel title="Other details from the firewall">
          <Facts rows={Object.entries(f.provider_attributes).map(([k, v]) => [k, String(v)])} />
        </Panel>
      </div>
    </>
  );
}

function Health({ firewall }: { firewall: FirewallDetail }) {
  const [hours, setHours] = useState("24");
  const { data, error } = useSWR<HealthSample[]>(`/firewalls/${firewall.id}/health?hours=${hours}`, { refreshInterval: 60_000, keepPreviousData: true });
  const at = (s: HealthSample) => new Date(s.taken_at).getTime();
  const to = data?.length ? at(data.at(-1)!) : 0;
  // At least an hour wide, so the first few readings do not look like a long history.
  const from = data?.length ? Math.min(at(data[0]!), to - 3_600_000) : 0;
  const series = (key: "dataplane_cpu" | "management_cpu" | "session_use" | "disk_used") => (data ?? []).map((s) => ({ at: at(s), value: s[key] }));
  const last = data?.at(-1);
  return (
    <Panel title="Health" action={<StatusBadge status={firewall.connected ? firewall.health : "disconnected"} />}>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <p className="text-sm">{firewall.health_reasons.length ? firewall.health_reasons.join(". ") : "All readings are within their limits"}. <span className="text-muted">Read every 5 minutes, last {dateTime(firewall.health_checked_at).toLowerCase() === "never" ? "never" : dateTime(firewall.health_checked_at)}.</span></p>
        <SelectField label="Period" value={hours} onChange={(e) => setHours(e.target.value)}><option value="6">Last 6 hours</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option></SelectField>
      </div>
      {error ? <ErrorState error={error} /> : !last ? <EmptyState title="No readings in this period" /> : (
        <>
          <div className="mt-5 grid gap-x-8 gap-y-6 md:grid-cols-2">
            <PercentChart title="Dataplane CPU" points={series("dataplane_cpu")} from={from} to={to} />
            <PercentChart title="Management CPU" points={series("management_cpu")} from={from} to={to} />
            <PercentChart title="Session table" points={series("session_use")} from={from} to={to} />
            <PercentChart title="System disk" points={series("disk_used")} from={from} to={to} />
          </div>
          <p className="mt-4 text-sm text-muted">
            Latest: {last.sessions?.toLocaleString() ?? "unknown"} of {last.sessions_max?.toLocaleString() ?? "unknown"} sessions, {last.new_sessions_per_second?.toLocaleString() ?? "unknown"} new per second, {last.throughput_kbps ? `${(last.throughput_kbps / 1e6).toFixed(2)} Gbps` : "unknown throughput"}.
          </p>
          <details className="mt-3 text-sm">
            <summary className="cursor-pointer font-medium text-petrol">Show the readings as a table</summary>
            <div className="mt-2 max-h-72 overflow-auto rounded-md border border-line" tabIndex={0} role="region" aria-label="Health readings">
              <table className="w-full text-left tabular-nums">
                <thead className="sticky top-0 bg-surface text-muted"><tr>{["Time", "Dataplane CPU", "Management CPU", "Session table", "System disk"].map((h) => <th key={h} scope="col" className="px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
                <tbody className="divide-y divide-line">
                  {[...data!].reverse().map((s) => <tr key={s.taken_at}><td className="px-3 py-1.5 whitespace-nowrap">{dateTime(s.taken_at)}</td>{[s.dataplane_cpu, s.management_cpu, s.session_use, s.disk_used].map((v, i) => <td key={i} className="px-3 py-1.5">{v === null ? "No reading" : `${v}%`}</td>)}</tr>)}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </Panel>
  );
}
