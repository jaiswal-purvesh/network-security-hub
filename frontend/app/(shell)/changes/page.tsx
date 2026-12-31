"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { Badge, ChangeBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { ChangeRow } from "@/lib/api/client";
import { CHANGE_STATUS, PRIORITIES, TYPE_SHORT } from "@/lib/changes";
import { dateTime, day, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const KEYS = ["view", "status", "change_type", "priority", "environment"] as const;
const VIEWS = [["", "All requests"], ["decide", "Waiting for my decision"], ["mine", "My requests"], ["deploy", "To deploy"]] as const;

export default function ChangesPage() {
  return <Guard permission="change:view"><Changes /></Guard>;
}

function Changes() {
  const url = useSearchParams();
  const can = useCan();
  const [text, setText] = useState(url.get("q") ?? "");
  const filters = { q: useDebounced(text.trim()), ...Object.fromEntries(KEYS.map((k) => [k, url.get(k) ?? ""])) } as Record<"q" | (typeof KEYS)[number], string>;
  const list = usePages<ChangeRow>("/changes", filters, { refreshInterval: 30_000 });
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const { data: mine } = useSWR<{ count: number }>("/changes/count?view=decide", { refreshInterval: 60_000 });
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(window.location.search);
    if (value) next.set(key, value); else next.delete(key);
    window.history.replaceState(null, "", `/changes?${next}`);
  };
  const pick = (key: (typeof KEYS)[number]) => ({ value: filters[key], onChange: (e: { target: { value: string } }) => set(key, e.target.value) });
  const button = "inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium";
  return (
    <>
      <PageHeader title="Change Management" description="Every firewall change starts as a request. It is checked, approved in stages, released by a second person and verified on the firewalls."
        action={<div className="flex flex-wrap gap-2">
          {can("data:export") && <a href={`/api/v1/changes/export?${query}`} className={`${button} border border-field bg-surface hover:border-petrol hover:text-petrol-dark`}>Download Excel</a>}
          {can("change:create") && <Link href="/changes/new" className={`${button} bg-petrol text-white hover:bg-petrol-dark`}>New change request</Link>}
        </div>} />
      <nav aria-label="Views" className="mb-4 flex gap-5 overflow-x-auto border-b border-line text-sm">
        {VIEWS.map(([key, label]) => (
          <button key={key} type="button" aria-current={filters.view === key ? "page" : undefined} onClick={() => set("view", key)}
            className={`border-b-2 py-2 font-medium whitespace-nowrap ${filters.view === key ? "border-petrol text-petrol-dark" : "border-transparent text-muted hover:text-ink"}`}>{label}{key === "decide" && !!mine?.count && ` (${mine.count})`}</button>
        ))}
      </nav>
      <Panel flush>
        <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-5">
          <TextField label="Request, application, address or person" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
          <SelectField label="Status" {...pick("status")}><option value="">Any status</option><option value="active">All open requests</option>{Object.entries(CHANGE_STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
          <SelectField label="Type" {...pick("change_type")}><option value="">Any type</option>{Object.entries(TYPE_SHORT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
          <SelectField label="Priority" {...pick("priority")}><option value="">Any priority</option>{Object.entries(PRIORITIES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
          <SelectField label="Environment" {...pick("environment")}><option value="">Any environment</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
        </div>
        <DataTable caption="Change requests" rows={list.rows} rowKey={(c) => c.id} error={list.error} onRetry={() => list.mutate()} pagination={list}
          empty={<EmptyState title={filters.view === "decide" ? "Nothing waits for your decision" : query.size ? "No request matches these filters" : "No change requests yet"}>{!query.size && (can("change:create") ? "Create the first one with the button above." : "Firewall engineers and security analysts create requests. Your role cannot, so that nobody both runs the platform and asks for changes.")}</EmptyState>} columns={[
            { key: "code", header: "Request", className: "whitespace-nowrap", cell: (c) => <><Link href={`/changes/${c.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{c.code}</Link>{c.emergency && <span className="mt-1 block"><Badge tone="critical">Emergency</Badge></span>}</> },
            { key: "status", header: "Status", cell: (c) => <ChangeBadge status={c.status} /> },
            { key: "what", header: "Change", className: "min-w-64", cell: (c) => <><span className="font-medium">{TYPE_SHORT[c.change_type]}</span><span className="block text-muted">{c.summary}</span></> },
            { key: "app", header: "Application", cell: (c) => <>{c.application}<span className="block text-muted">{ENVIRONMENTS[c.environment]}</span></> },
            { key: "group", header: "Device group", className: "whitespace-nowrap", cell: (c) => c.device_group },
            { key: "waiting", header: "Waiting for", cell: (c) => c.waiting_for ?? <span className="text-muted">Nobody</span> },
            { key: "priority", header: "Priority", cell: (c) => PRIORITIES[c.priority] },
            { key: "when", header: "Planned", className: "whitespace-nowrap", cell: (c) => <>{dateTime(c.implementation_at)}{c.expires_on && <span className="block text-muted">until {day(c.expires_on)}</span>}</> },
            { key: "by", header: "Requester", className: "whitespace-nowrap", cell: (c) => c.requester },
          ]} />
      </Panel>
    </>
  );
}
