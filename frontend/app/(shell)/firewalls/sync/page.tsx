"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import useSWR from "swr";

import { SyncButton } from "@/components/firewalls/sync-button";
import { FirewallTabs } from "@/components/firewalls/tabs";
import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { SelectField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Integration, Job, PolicySnapshot } from "@/lib/api/client";
import { dateTime, every } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePages } from "@/lib/use-pages";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";

export default function SyncPage() {
  return <Guard permission="job:view"><Sync /></Guard>;
}

function took(j: Job): string {
  if (!j.started_at || !j.finished_at) return "";
  const seconds = Math.max(1, Math.round((new Date(j.finished_at).getTime() - new Date(j.started_at).getTime()) / 1000));
  return seconds < 120 ? `${seconds} s` : `${Math.round(seconds / 60)} min`;
}

function outcome(j: Job): string {
  const r = j.result as Record<string, number>;
  const parts = [];
  if (r.firewalls !== undefined) parts.push(`${r.firewalls} firewalls`);
  if (r.security_rules !== undefined) parts.push(`${r.security_rules} security rules, ${r.nat_rules} NAT rules, ${r.objects} objects`);
  const changes = ([["added", (r.added ?? 0) + (r.rules_added ?? 0)], ["changed", (r.changed ?? 0) + (r.rules_changed ?? 0)], ["removed", (r.removed ?? 0) + (r.rules_removed ?? 0)]] as const).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`);
  if (r.security_rules !== undefined) parts.push(changes.length ? changes.join(", ") : "nothing changed");
  if (r.hit_counts_failed) parts.push(`${r.hit_counts_failed} hit counters not read`);
  if (r.health_failed) parts.push(`${r.health_failed} health readings failed`);
  return parts.join(". ");
}

function Sync() {
  const can = useCan();
  const router = useRouter();
  const integration = useSearchParams().get("integration") ?? "";
  const { data: systems, error, mutate } = useSWR<Integration[]>(can("integration:view") ? "/integrations" : null, { refreshInterval: 5000 });
  const jobs = usePages<Job>("/jobs", { job_type: "integration.sync", integration }, { refreshInterval: 5000 });
  const copies = usePages<PolicySnapshot>("/policy-snapshots", { integration }, { refreshInterval: 60_000 });
  const connected = systems?.filter((s) => s.connector_available && s.type !== "servicenow");
  return (
    <>
      <PageHeader title="Firewall Management" description="How fresh the data is, and what each synchronisation found. A failed one changes nothing: the last good data stays."
        action={<SyncButton label="Synchronise now" onStarted={() => { void jobs.mutate(); void mutate(); }} />} />
      <FirewallTabs />
      <div className="space-y-5">
        <Panel title="Connected systems" flush>
          <DataTable caption="Connected systems" rows={connected} rowKey={(i) => i.id} error={error} onRetry={() => mutate()} empty={<EmptyState title="No system registered" />} columns={[
            { key: "name", header: "System", cell: (i) => <><Link href={`/administration/integrations?open=${i.id}`} className={LINK}>{i.name}</Link>{i.data_origin !== "live" && <span className="ml-2"><StatusBadge status={i.data_origin} /></span>}</> },
            { key: "status", header: "Status", cell: (i) => <StatusBadge status={i.status} /> },
            { key: "detail", header: "Last answer", cell: (i) => i.status_detail ?? "Not contacted yet" },
            { key: "synced", header: "Last synchronised", className: "whitespace-nowrap", cell: (i) => dateTime(i.last_synced_at) },
            { key: "interval", header: "Interval", className: "whitespace-nowrap", cell: (i) => every(i.sync_interval_minutes) },
            { key: "next", header: "Next", className: "whitespace-nowrap", cell: (i) => i.status === "disabled" ? "Disabled" : i.next_sync_at ? dateTime(i.next_sync_at) : i.sync_interval_minutes ? "Soon" : "By hand" },
          ]} />
        </Panel>
        <Panel title="History" flush>
          <div className="border-b border-line p-4 sm:max-w-sm">
            <SelectField label="System" value={integration} onChange={(e) => router.replace(e.target.value ? `/firewalls/sync?integration=${e.target.value}` : "/firewalls/sync", { scroll: false })}>
              <option value="">Any system</option>{connected?.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}
            </SelectField>
          </div>
          <DataTable caption="Synchronisation history" rows={jobs.rows} rowKey={(j) => j.id} error={jobs.error} onRetry={() => jobs.mutate()} pagination={jobs} empty={<EmptyState title="No synchronisation yet" />} columns={[
            { key: "when", header: "Started", className: "whitespace-nowrap", cell: (j) => dateTime(j.started_at ?? j.created_at) },
            { key: "system", header: "System", cell: (j) => j.integration_name },
            { key: "status", header: "Status", cell: (j) => <StatusBadge status={j.status} /> },
            { key: "why", header: "Started by", className: "whitespace-nowrap", cell: (j) => j.trigger === "manual" ? "A user" : j.trigger === "retry" ? `New attempt, number ${j.attempt}` : "Schedule" },
            { key: "took", header: "Took", className: "whitespace-nowrap tabular-nums", cell: took },
            { key: "result", header: "Result", cell: (j) => <>{j.error && <span className="block text-critical">{j.error}</span>}{outcome(j)}</> },
          ]} />
        </Panel>
        <Panel title="Copies of the policy" flush>
          <p className="border-b border-line px-4 py-3 text-sm text-muted">Every time the rules or objects change, the Hub keeps a copy as Panorama sent it. A copy holds rules, addresses and services only. It is for comparing and auditing, not for restoring a firewall.</p>
          <DataTable caption="Copies of the policy" rows={copies.rows} rowKey={(s) => s.id} error={copies.error} onRetry={() => copies.mutate()} pagination={copies} empty={<EmptyState title="No copies yet" />} columns={[
            { key: "when", header: "Taken", className: "whitespace-nowrap", cell: (s) => dateTime(s.taken_at) },
            { key: "system", header: "System", cell: (s) => s.integration_name },
            { key: "content", header: "Contents", cell: (s) => `${s.rules.toLocaleString()} rules, ${s.objects.toLocaleString()} objects` },
            { key: "hash", header: "SHA-256", cell: (s) => <span className="font-mono text-[0.8125rem]" title={s.sha256}>{s.sha256.slice(0, 12)}</span> },
            { key: "file", header: "File", cell: (s) => can("backup:download") ? <a href={`/api/v1/policy-snapshots/${s.id}/download`} className={LINK}>Download, {Math.max(1, Math.round(s.size / 1024)).toLocaleString()} KB</a> : `${Math.max(1, Math.round(s.size / 1024)).toLocaleString()} KB` },
          ]} />
        </Panel>
      </div>
    </>
  );
}
