"use client";

import Link from "next/link";
import useSWR from "swr";

import { Badge, StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { FigureStrip, PageHeader, Panel, type Figure } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { Dashboard, SystemStatus } from "@/lib/api/client";
import { actionLabel, timeAgo } from "@/lib/format";
import { flatten, NAVIGATION } from "@/lib/navigation";
import { useCan, useSession } from "@/lib/session";

const LINK = "text-sm font-medium text-petrol hover:underline";

export default function DashboardPage() {
  const me = useSession();
  const can = useCan();
  const { data, error, mutate } = useSWR<Dashboard>("/dashboard/summary", { refreshInterval: 60_000 });
  const { data: system } = useSWR<SystemStatus>(can("settings:view") ? "/system/status" : null, { refreshInterval: 60_000 });
  if (error && !data) return <ErrorState error={error} onRetry={() => mutate()} />;

  const total = data?.integrations ? Object.values(data.integrations).reduce((a, b) => a + b, 0) : 0;
  const figures: Figure[] = [];
  if (data?.integrations) figures.push({ label: "Connected systems", value: `${data.integrations.connected} of ${total}`, note: total ? `${data.integrations.error} with an error` : "None registered yet" });
  if (data?.users) figures.push({ label: "Users", value: data.users.active, note: `${data.users.signed_in} active sessions` });
  if (data?.audit_events_24h != null) figures.push({ label: "Audit events, last 24 hours", value: data.audit_events_24h });
  if (data) figures.push({ label: "Unread notifications", value: data.unread_notifications });

  return (
    <>
      <PageHeader title="Dashboard" description={`Signed in as ${me.display_name}, ${me.roles.map((r) => r.name).join(" and ") || "no role"}.`} />
      <div className="space-y-5">
        {figures.length > 0 && <FigureStrip figures={figures} />}
        <Panel title="Firewall security" action={can("integration:manage") ? <Link href="/administration/integrations" className={LINK}>Register a system</Link> : undefined}>
          <EmptyState title="No firewall data yet">
            Firewalls, rules and findings appear here once the Panorama connector is delivered in Phase 3 and a system is connected. No sample figures are shown in their place.
          </EmptyState>
        </Panel>
        <div className="grid items-start gap-5 xl:grid-cols-[3fr_2fr]">
          {data?.recent_activity && (
            <Panel title="Recent activity" flush action={<Link href="/administration/audit" className={LINK}>Open the audit log</Link>}>
              <DataTable caption="Recent activity" rows={data.recent_activity} rowKey={(r) => r.id} empty={<EmptyState title="Nothing recorded yet" />} columns={[
                { key: "what", header: "Action", cell: (r) => actionLabel(r.action, r.outcome) },
                { key: "who", header: "User", cell: (r) => r.actor_label },
                { key: "outcome", header: "Outcome", cell: (r) => <StatusBadge status={r.outcome} /> },
                { key: "when", header: "When", className: "whitespace-nowrap", cell: (r) => timeAgo(r.occurred_at) },
              ]} />
            </Panel>
          )}
          <div className="space-y-5">
            {system && (
              <Panel title="Platform health">
                <ul className="space-y-2.5 text-sm">
                  {system.checks.map((c) => (
                    <li key={c.name} className="flex items-baseline justify-between gap-4">
                      <span><span className="font-medium capitalize">{c.name}</span> <span className="text-muted">{c.detail}</span></span>
                      <Badge tone={c.ok ? "ok" : "critical"}>{c.ok ? "Working" : "Problem"}</Badge>
                    </li>
                  ))}
                </ul>
              </Panel>
            )}
            {data?.recent_jobs && (
              <Panel title="Recent jobs" flush action={<Link href="/administration/jobs" className={LINK}>See all jobs</Link>}>
                <DataTable caption="Recent jobs" rows={data.recent_jobs} rowKey={(r) => r.id} empty={<EmptyState title="No jobs have run yet" />} columns={[
                  { key: "job", header: "Job", cell: (r) => r.label },
                  { key: "status", header: "Status", cell: (r) => <StatusBadge status={r.status} /> },
                  { key: "when", header: "Started", className: "whitespace-nowrap", cell: (r) => timeAgo(r.created_at) },
                ]} />
              </Panel>
            )}
          </div>
        </div>
        <Panel title="Modules on the way">
          <ul className="grid gap-x-8 gap-y-2 text-sm sm:grid-cols-2 xl:grid-cols-3">
            {flatten(NAVIGATION).filter((i) => i.soon).sort((a, b) => a.soon!.phase - b.soon!.phase).map((i) => (
              <li key={i.href} className="flex justify-between gap-4 border-b border-line pb-2">
                <Link href={i.href} className="hover:text-petrol hover:underline">{i.parent ? `${i.parent}: ${i.title}` : i.title}</Link>
                <span className="shrink-0 text-muted">Phase {i.soon!.phase}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </>
  );
}
