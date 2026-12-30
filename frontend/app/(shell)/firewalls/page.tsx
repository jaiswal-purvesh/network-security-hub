"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { FirewallFigures, SimulatedNotice } from "@/components/firewalls/summary";
import { FirewallTabs } from "@/components/firewalls/tabs";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Firewall, FirewallSummary, Scope } from "@/lib/api/client";
import { useCan } from "@/lib/session";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const STATES = [["disconnected", "Disconnected"], ["critical", "Critical health"], ["warning", "Health warning"], ["out_of_sync", "Policy out of sync"], ["good", "Good health"], ["unknown", "Health unknown"]];

export default function FirewallsPage() {
  const router = useRouter();
  const url = useSearchParams();
  const can = useCan();
  const [text, setText] = useState(url.get("q") ?? "");
  const filters = { q: useDebounced(text.trim()), state: url.get("state") ?? "", scope: url.get("scope") ?? "", removed: url.get("removed") ?? "" };
  const list = usePages<Firewall>("/firewalls", filters, { refreshInterval: 60_000 });
  const { data: summary } = useSWR<FirewallSummary>("/firewalls/summary", { refreshInterval: 60_000 });
  const { data: scopes } = useSWR<Scope[]>("/scopes");
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(url);
    if (value) next.set(key, value); else next.delete(key);
    router.replace(`/firewalls?${next}`, { scroll: false });
  };
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const filtered = [...query].length > 0;

  return (
    <>
      <PageHeader title="Firewall Management" description="Firewalls found through Panorama or added on their own. The Hub only reads from them."
        action={can("data:export") && <a href={`/api/v1/firewalls/export?${query}`} className="inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark">Download CSV</a>} />
      <FirewallTabs />
      <div className="space-y-5">
        {summary && summary.total > 0 && <><SimulatedNotice count={summary.simulated} total={summary.total} /><FirewallFigures summary={summary} /></>}
        <Panel flush>
          <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-2 xl:grid-cols-[2fr_1fr_1fr_1fr]">
            <TextField label="Name, address, serial, model or version" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
            <SelectField label="State" value={filters.state} onChange={(e) => set("state", e.target.value)}>
              <option value="">Any state</option>{STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </SelectField>
            <SelectField label="Device group" value={filters.scope} onChange={(e) => set("scope", e.target.value)}>
              <option value="">Any device group</option>
              {scopes?.filter((s) => s.firewall_count).map((s) => <option key={s.id} value={s.id}>{s.kind === "vsys" ? `${s.integration_name}: ${s.name}` : s.name}</option>)}
            </SelectField>
            <SelectField label="Show" value={filters.removed} onChange={(e) => set("removed", e.target.value)}>
              <option value="">Current firewalls</option><option value="true">Removed firewalls</option>
            </SelectField>
          </div>
          <DataTable caption="Firewalls" rows={list.rows} rowKey={(f) => f.id} error={list.error} onRetry={() => list.mutate()} pagination={{ ...list, labels: ["Previous", "Next"] }}
            empty={filtered ? <EmptyState title="No firewall matches these filters" /> : (
              <EmptyState title="No firewalls yet">
                {can("integration:view") ? <>They appear after the first synchronisation. Check the state of your systems under <Link href="/administration/integrations" className="font-medium text-petrol underline underline-offset-4">Integrations</Link>.</> : "They appear after the first synchronisation."}
              </EmptyState>
            )} columns={[
              { key: "name", header: "Name", cell: (f) => <><Link href={`/firewalls/${f.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{f.hostname}</Link>{f.data_origin !== "live" && <span className="ml-2"><StatusBadge status={f.data_origin} /></span>}</>, className: "whitespace-nowrap" },
              { key: "address", header: "Address", cell: (f) => <span className="font-mono text-[0.8125rem]">{f.management_ip ?? "None"}</span> },
              { key: "model", header: "Model", cell: (f) => f.model, className: "whitespace-nowrap" },
              { key: "version", header: "PAN-OS", className: "whitespace-nowrap", cell: (f) => <>{f.version}{(f.support === "ended" || f.support === "extended_only") && <span className="ml-2"><StatusBadge status={f.support} /></span>}</> },
              { key: "ha", header: "High availability", cell: (f) => <span className="capitalize">{f.ha_state ?? "None"}</span> },
              { key: "group", header: "Device group", cell: (f) => [...new Set(f.device_groups.map((g) => g.name))].join(", ") || "None" },
              { key: "policy", header: "Policy", cell: (f) => <StatusBadge status={f.policy_status} /> },
              { key: "health", header: "Health", cell: (f) => f.removed_at ? <Badge>Removed</Badge> : <span title={f.health_reasons.join(", ")}><StatusBadge status={f.connected ? f.health : "disconnected"} /></span> },
            ]} />
        </Panel>
      </div>
    </>
  );
}
