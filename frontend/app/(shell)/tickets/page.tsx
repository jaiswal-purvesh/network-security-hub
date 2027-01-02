"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { ImportTickets } from "@/components/tickets/import-tickets";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { FigureStrip, PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { ServiceNowConnection, TicketRow, TicketSummary } from "@/lib/api/client";
import { dateTime, day, ENVIRONMENTS, timeAgo } from "@/lib/format";
import { useCan } from "@/lib/session";
import { FETCH, service, TICKET_STATUS } from "@/lib/tickets";
import { useDebounced } from "@/lib/use-debounced";
import { countText, VALIDATION } from "@/lib/validation";
import { usePages } from "@/lib/use-pages";

const KEYS = ["view", "status", "environment"] as const;
const VIEWS = [["", "All tickets"], ["attention", "To clarify"], ["mine", "Added by me"]] as const;

export default function TicketsPage() {
  return <Guard permission="ticket:view"><Tickets /></Guard>;
}

function Tickets() {
  const url = useSearchParams();
  const can = useCan();
  const [adding, setAdding] = useState(false);
  const [text, setText] = useState(url.get("q") ?? "");
  const filters = { q: useDebounced(text.trim()), ...Object.fromEntries(KEYS.map((k) => [k, url.get(k) ?? ""])) } as Record<"q" | (typeof KEYS)[number], string>;
  const { data: s, mutate: again } = useSWR<TicketSummary>("/tickets/summary", { refreshInterval: (d?: TicketSummary) => (d?.waiting ? 2_000 : 30_000) });
  const list = usePages<TicketRow>("/tickets", filters, { refreshInterval: (d) => (d?.items.some((t) => t.fetch_state === "waiting") ? 2_000 : 30_000) });
  const { data: connections } = useSWR<ServiceNowConnection[]>("/tickets/connections", { refreshInterval: 30_000 });
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(window.location.search);
    if (value) next.set(key, value); else next.delete(key);
    window.history.replaceState(null, "", `/tickets?${next}`);
  };
  const pick = (key: (typeof KEYS)[number]) => ({ value: filters[key], onChange: (e: { target: { value: string } }) => set(key, e.target.value) });
  const broken = connections?.filter((c) => c.status === "error") ?? [];
  return (
    <>
      <PageHeader title="ServiceNow RITMs" description="Network access requests from ServiceNow. Every ticket keeps its own status there; the status here shows how far the work in the Hub is."
        action={<div className="flex flex-wrap gap-2">
          {can("data:export") && <a href={`/api/v1/tickets/export?${query}`} className="inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark">Download Excel</a>}
          {can("ticket:manage") && <Button variant="primary" onClick={() => setAdding(true)}>Add tickets</Button>}
        </div>} />
      <div className="space-y-5">
        {broken.map((c) => <p key={c.id} role="alert" className="rounded-md bg-critical-tint px-4 py-2.5 text-sm text-critical"><strong className="font-semibold">{c.name} cannot be read.</strong> {c.status_detail} The tickets below show what was read last.</p>)}
        {connections?.length === 0 && <p className="rounded-md bg-warn-tint px-4 py-2.5 text-sm text-warn">No ServiceNow is connected. {can("integration:manage") ? <Link href="/administration/integrations" className="font-medium underline underline-offset-4">Add one under Integrations</Link> : "An administrator adds one under Integrations."}</p>}
        <FigureStrip figures={[
          { label: "Tickets", value: s?.total ?? "–", note: s?.waiting ? `${s.waiting} being read` : undefined },
          { label: "Network rules", value: s?.rules ?? "–", note: s?.rule_trouble ? `${s.rule_trouble} to clarify` : undefined },
          { label: "To clarify", value: s?.attention ?? "–", note: "Incomplete, unclear or not found" },
          { label: "Rules validated", value: s ? Object.values(s.by_validation).reduce((a, b) => a + (b ?? 0), 0) : "–", note: s ? countText(s.by_validation).map(([k, n]) => `${n} ${VALIDATION[k][1].toLowerCase()}`).join(", ") || undefined : undefined },
        ]} />
        <div>
          <nav aria-label="Views" className="mb-4 flex gap-5 overflow-x-auto border-b border-line text-sm">
            {VIEWS.map(([key, label]) => (
              <button key={key} type="button" aria-current={filters.view === key ? "page" : undefined} onClick={() => set("view", key)}
                className={`border-b-2 py-2 font-medium whitespace-nowrap ${filters.view === key ? "border-petrol text-petrol-dark" : "border-transparent text-muted hover:text-ink"}`}>{label}</button>
            ))}
          </nav>
          <Panel flush>
            <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-3">
              <TextField label="RITM, application, address or person" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
              <SelectField label="Status in the Hub" {...pick("status")}><option value="">Any status</option>{Object.entries(TICKET_STATUS).map(([k, [, v]]) => <option key={k} value={k}>{v}</option>)}</SelectField>
              <SelectField label="Environment" {...pick("environment")}><option value="">Any environment</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            </div>
            <DataTable caption="ServiceNow tickets" rows={list.rows} rowKey={(t) => t.id} error={list.error} onRetry={() => list.mutate()} pagination={list}
              empty={<EmptyState title={query.size ? "No ticket matches these filters" : "No tickets yet"}>{!query.size && (can("ticket:manage") ? "Bring in the first ones with Add tickets." : "A firewall engineer brings them in.")}</EmptyState>} columns={[
                { key: "number", header: "Ticket", className: "whitespace-nowrap", cell: (t) => <><Link href={`/tickets/${t.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{t.number}</Link>{t.data_origin !== "live" && <span className="mt-1 block"><StatusBadge status={t.data_origin} /></span>}</> },
                { key: "status", header: "In the Hub", cell: (t) => <><Badge tone={TICKET_STATUS[t.status][0]}>{TICKET_STATUS[t.status][1]}</Badge>{(t.missing.length > 0 || t.problems.length > 0 || t.rule_trouble > 0) && <span className="mt-1 block"><Badge tone="warn">To clarify</Badge></span>}</> },
                { key: "snow", header: "In ServiceNow", className: "whitespace-nowrap", cell: (t) => t.servicenow_state || <span className="text-muted">Unknown</span> },
                { key: "app", header: "Application", cell: (t) => <>{t.application || <span className="text-muted">Not given</span>}<span className="block text-muted">{t.environment ? ENVIRONMENTS[t.environment] : ""}</span></> },
                { key: "traffic", header: "Traffic", className: "min-w-64", cell: (t) => !t.last_read_at ? null : t.rule_count > 1 || !t.sources.length ? <Link href={`/tickets/${t.id}`} className="text-petrol underline-offset-4 hover:underline">{t.rule_count} network {t.rule_count === 1 ? "rule" : "rules"}</Link> : <><span className="font-mono text-[0.8125rem]">{short(t.sources)} to {short(t.destinations)}</span><span className="block text-muted">{service(t)}</span></> },
                { key: "validation", header: "Rules validated", className: "min-w-40", cell: (t) => t.validation_state === "waiting" && t.last_read_at ? <Badge tone="info">Running</Badge> : t.validation_state === "failed" ? <Badge tone="critical">Broke off</Badge> : <span className="flex flex-wrap gap-1">{countText(t.validation_counts).map(([k, n]) => <Badge key={k} tone={VALIDATION[k][0]}>{n} {VALIDATION[k][1].toLowerCase()}</Badge>)}</span> },
                { key: "by", header: "Requested by", className: "whitespace-nowrap", cell: (t) => t.requested_by },
                { key: "when", header: "Wanted", className: "whitespace-nowrap", cell: (t) => t.start_on ? <>{day(t.start_on)}{t.end_on && <span className="block text-muted">until {day(t.end_on)}</span>}</> : "" },
                { key: "read", header: "Last read", className: "whitespace-nowrap", cell: (t) => t.fetch_state === "ok" && t.last_read_at ? <span title={dateTime(t.last_read_at)}>{timeAgo(t.last_read_at)}</span> : <Badge tone={FETCH[t.fetch_state][0]}>{FETCH[t.fetch_state][1]}</Badge> },
                { key: "clarify", header: "To clarify", className: "min-w-48", cell: (t) => <Clarify t={t} /> },
              ]} />
          </Panel>
        </div>
      </div>
      {adding && <ImportTickets onClose={() => setAdding(false)} onDone={() => { void again(); void list.mutate(); }} />}
    </>
  );
}

const short = (list: string[]) => (list.length === 0 ? "?" : list.length > 2 ? `${list[0]} and ${list.length - 1} more` : list.join(", "));

function Clarify({ t }: { t: TicketRow }) {
  return <>{t.missing.length > 0 && <span className="block">Missing: {t.missing.join(", ")}</span>}{t.problems.map((p) => <span key={p} className="block">{p}</span>)}{t.rule_trouble > 0 && <span className="block">{t.rule_trouble} of {t.rule_count} {t.rule_count === 1 ? "rule" : "rules"} to clarify</span>}{t.fetch_error && t.fetch_state !== "ok" && <span className="block text-critical">{t.fetch_error}</span>}</>;
}
