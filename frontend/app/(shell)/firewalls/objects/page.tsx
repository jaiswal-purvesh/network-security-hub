"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { Names } from "@/components/firewalls/names";
import { FirewallTabs } from "@/components/firewalls/tabs";
import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { PolicyObject, Scope } from "@/lib/api/client";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const KINDS = { address: "Address", address_group: "Address group", service: "Service", service_group: "Service group" };

export default function ObjectsPage() {
  return <Guard permission="policy:view"><Objects /></Guard>;
}

function Objects() {
  const [text, setText] = useState(useSearchParams().get("q") ?? "");
  const [kind, setKind] = useState("");
  const [scope, setScope] = useState("");
  const filters = { q: useDebounced(text.trim()), kind, scope };
  const list = usePages<PolicyObject>("/policy-objects", filters);
  const { data: scopes } = useSWR<Scope[]>("/scopes");
  return (
    <>
      <PageHeader title="Firewall Management" description="Addresses, services and their groups. A device group can use its own objects and those of every group above it." />
      <FirewallTabs />
      <Panel flush>
        <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-[2fr_1fr_1fr]">
          <TextField label="Name, value, member or description" maxLength={100} value={text} onChange={(e) => setText(e.target.value)} />
          <SelectField label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}><option value="">Any kind</option>{Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
          <SelectField label="Defined in" value={scope} onChange={(e) => setScope(e.target.value)}>
            <option value="">Any device group</option>{scopes?.map((s) => <option key={s.id} value={s.id}>{s.kind === "device_group" ? s.name : `${s.integration_name}: ${s.name}`}</option>)}
          </SelectField>
        </div>
        <DataTable caption="Objects" rows={list.rows} rowKey={(o) => o.id} error={list.error} onRetry={() => list.mutate()} pagination={{ ...list, labels: ["Previous", "Next"] }}
          empty={text || kind || scope ? <EmptyState title="No object matches these filters" /> : <EmptyState title="No objects yet">They appear after the first synchronisation.</EmptyState>} columns={[
            { key: "name", header: "Name", cell: (o) => <>{o.name}{o.data_origin !== "live" && <span className="ml-2"><StatusBadge status={o.data_origin} /></span>}{o.description && <span className="block text-muted">{o.description}</span>}</> },
            { key: "kind", header: "Kind", className: "whitespace-nowrap", cell: (o) => KINDS[o.kind] },
            { key: "value", header: "Value or members", cell: (o) => o.members.length ? <Names of={o.members} max={5} /> : <span className="font-mono text-[0.8125rem] break-all">{o.value || "Empty"}</span> },
            { key: "where", header: "Defined in", cell: (o) => o.device_group },
            { key: "rules", header: "Used by", className: "whitespace-nowrap", cell: (o) => <Link href={`/firewalls/rules?q=${encodeURIComponent(o.name)}`} className="font-medium text-petrol underline-offset-4 hover:underline">Find rules</Link> },
          ]} />
      </Panel>
    </>
  );
}
