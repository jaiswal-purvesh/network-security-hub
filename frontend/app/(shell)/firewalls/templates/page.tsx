"use client";

import Link from "next/link";
import useSWR from "swr";

import { FirewallTabs } from "@/components/firewalls/tabs";
import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { PolicyTemplate } from "@/lib/api/client";

export default function TemplatesPage() {
  return <Guard permission="policy:view"><Templates /></Guard>;
}

function Templates() {
  const { data, error, mutate } = useSWR<PolicyTemplate[]>("/policy-templates");
  const stacks = data?.filter((t) => t.kind === "template_stack");
  const users = (name: string, system: string) => stacks?.filter((s) => s.integration_name === system && s.members.includes(name)).map((s) => s.name) ?? [];
  const mark = (t: PolicyTemplate) => t.data_origin !== "live" && <span className="ml-2"><StatusBadge status={t.data_origin} /></span>;
  return (
    <>
      <PageHeader title="Firewall Management" description="Templates carry the network and device settings of firewalls. The Hub reads their names and members only, because their contents can hold passwords and keys." />
      <FirewallTabs />
      <div className="space-y-5">
        <Panel title="Template stacks" flush>
          <DataTable caption="Template stacks" rows={stacks} rowKey={(t) => t.id} error={error} onRetry={() => mutate()} empty={<EmptyState title="No template stacks">They appear after a synchronisation with Panorama.</EmptyState>} columns={[
            { key: "name", header: "Stack", cell: (t) => <>{t.name}{mark(t)}</> },
            { key: "members", header: "Templates, highest priority first", cell: (t) => <ol>{t.members.map((m) => <li key={m}>{m}</li>)}</ol> },
            { key: "firewalls", header: "Firewalls", cell: (t) => t.firewalls.length ? <ul>{t.firewalls.map((f) => <li key={f.id}><Link href={`/firewalls/${f.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{f.hostname}</Link></li>)}</ul> : "None" },
            { key: "system", header: "System", cell: (t) => t.integration_name },
          ]} />
        </Panel>
        <Panel title="Templates" flush>
          <DataTable caption="Templates" rows={data?.filter((t) => t.kind === "template")} rowKey={(t) => t.id} error={error} onRetry={() => mutate()} empty={<EmptyState title="No templates" />} columns={[
            { key: "name", header: "Template", cell: (t) => <>{t.name}{mark(t)}</> },
            { key: "stacks", header: "Used in", cell: (t) => users(t.name, t.integration_name).join(", ") || "No stack" },
            { key: "system", header: "System", cell: (t) => t.integration_name },
          ]} />
        </Panel>
      </div>
    </>
  );
}
