"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { FirewallDialog } from "@/components/firewalls/edit-firewall";
import { ImportDialog } from "@/components/firewalls/import-firewalls";
import { FirewallFigures, SimulatedNotice } from "@/components/firewalls/summary";
import { SyncButton } from "@/components/firewalls/sync-button";
import { FirewallTabs } from "@/components/firewalls/tabs";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Firewall, FirewallSummary, Scope } from "@/lib/api/client";
import { connection, dateTime, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const Unset = () => <span className="text-muted">Not set</span>;
const BUTTON = "inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark";
const STATES = [["disconnected", "Disconnected"], ["not_monitored", "Not monitored"], ["critical", "Critical health"], ["warning", "Health warning"], ["out_of_sync", "Policy out of sync"], ["good", "Good health"], ["unknown", "Health unknown"]];

export default function FirewallsPage() {
  const url = useSearchParams();
  const can = useCan();
  const [text, setText] = useState(url.get("q") ?? "");
  const filters = { q: useDebounced(text.trim()), state: url.get("state") ?? "", scope: url.get("scope") ?? "", environment: url.get("environment") ?? "", location: url.get("location") ?? "", removed: url.get("removed") ?? "" };
  const list = usePages<Firewall>("/firewalls", filters, { refreshInterval: 60_000 });
  const { data: summary, mutate: reloadSummary } = useSWR<FirewallSummary>("/firewalls/summary", { refreshInterval: 60_000 });
  const { data: locations, mutate: reloadLocations } = useSWR<string[]>("/firewalls/locations");
  const [dialog, setDialog] = useState<"add" | "import" | null>(null);
  const reload = () => { void list.mutate(); void reloadSummary(); void reloadLocations(); };
  const { data: scopes } = useSWR<Scope[]>("/scopes");
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(window.location.search);
    if (value) next.set(key, value); else next.delete(key);
    window.history.replaceState(null, "", `/firewalls?${next}`);
  };
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const filtered = [...query].length > 0;

  return (
    <>
      <PageHeader title="Firewall Management" description="Firewalls found through Panorama or added on their own. The Hub only reads from them."
        action={<div className="flex flex-wrap gap-2">
          <SyncButton label="Discover from Panorama" only="panorama" onStarted={reload} />
          {can("data:export") && <a href={`/api/v1/firewalls/export?${query}`} className={BUTTON}>Download Excel</a>}
          {can("inventory:edit") && <><Button onClick={() => setDialog("import")}>Import CSV</Button><Button variant="primary" onClick={() => setDialog("add")}>Add firewall</Button></>}
        </div>} />
      <FirewallTabs />
      <div className="space-y-5">
        {summary && summary.total > 0 && <><SimulatedNotice count={summary.simulated} total={summary.total} /><FirewallFigures summary={summary} /></>}
        <Panel flush>
          <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr]">
            <TextField label="Name, ID, address, serial, model or owner" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
            <SelectField label="State" value={filters.state} onChange={(e) => set("state", e.target.value)}>
              <option value="">Any state</option>{STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </SelectField>
            <SelectField label="Environment" value={filters.environment} onChange={(e) => set("environment", e.target.value)}>
              <option value="">Any environment</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </SelectField>
            <SelectField label="Location" value={filters.location} onChange={(e) => set("location", e.target.value)}>
              <option value="">Any location</option>{locations?.map((v) => <option key={v} value={v}>{v}</option>)}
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
              { key: "code", header: "ID", className: "whitespace-nowrap tabular-nums", cell: (f) => f.code },
              { key: "name", header: "Firewall name", className: "whitespace-nowrap", cell: (f) => <><Link href={`/firewalls/${f.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{f.hostname}</Link>{f.data_origin !== "live" && <span className="ml-2"><StatusBadge status={f.data_origin} /></span>}</> },
              { key: "vendor", header: "Vendor", className: "whitespace-nowrap", cell: (f) => f.vendor },
              { key: "address", header: "Management IP", cell: (f) => f.management_ip ? <span className="font-mono text-[0.8125rem]">{f.management_ip}</span> : "None" },
              { key: "connection", header: "Connection", cell: (f) => f.removed_at ? <Badge>Removed</Badge> : <StatusBadge status={connection(f)} /> },
              { key: "policy", header: "Configuration", cell: (f) => <StatusBadge status={f.policy_status} /> },
              { key: "location", header: "Location", cell: (f) => f.location ?? <Unset /> },
              { key: "environment", header: "Environment", cell: (f) => f.environment ? ENVIRONMENTS[f.environment] : <Unset /> },
              { key: "model", header: "Device model", cell: (f) => f.model, className: "whitespace-nowrap" },
              { key: "version", header: "PAN-OS", className: "whitespace-nowrap", cell: (f) => <>{f.version}{(f.support === "ended" || f.support === "extended_only") && <span className="ml-2"><StatusBadge status={f.support} /></span>}</> },
              { key: "ha", header: "HA status", cell: (f) => <span className="capitalize">{f.ha_state ?? "None"}</span> },
              { key: "health", header: "Health", cell: (f) => <span title={f.health_reasons.join(", ")}><StatusBadge status={f.health} /></span> },
              { key: "seen", header: "Last synchronised", className: "whitespace-nowrap", cell: (f) => f.integration_id ? dateTime(f.last_seen_at) : "Never" },
            ]} />
        </Panel>
      </div>
      {dialog === "add" && <FirewallDialog onClose={() => setDialog(null)} onSaved={reload} />}
      {dialog === "import" && <ImportDialog onClose={() => setDialog(null)} onDone={reload} />}
    </>
  );
}
