"use client";

import { useState } from "react";
import useSWR from "swr";

import { RuleReportView } from "@/components/tickets/rule-report";
import { Badge, type Tone } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { Facts } from "@/components/ui/facts";
import { SelectField, TextField } from "@/components/ui/form";
import { Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Ticket, TicketRule } from "@/lib/api/client";
import { useCan } from "@/lib/session";
import { countRules, pickRules, serviceText, type RuleFilter, type RuleSort } from "@/lib/ticket-rules";
import { countText, ORDER, PATH, VALIDATION, verdict } from "@/lib/validation";

const ENTRY: Record<TicketRule["entry"], [Tone, string]> = { complete: ["ok", "Complete"], incomplete: ["warn", "Incomplete"], invalid: ["critical", "Invalid"] };
const RELATED: Record<TicketRule["related"][number]["kind"], string> = { duplicate: "Same traffic as rule", covered: "Covered by rule", covers: "Covers rule", overlap: "Overlaps rule" };
const PAGE = 25;
const MONO = "font-mono text-[0.8125rem] break-words";

/** Every rule of a ticket. There are at most a hundred, so searching and sorting happen here. */
export function NetworkRules({ ticket }: { ticket: Ticket }) {
  const can = useCan();
  // These move with every change in ServiceNow and with every validation, so the rules are read again exactly then.
  const { data, error, mutate } = useSWR<TicketRule[]>(ticket.rule_count ? `/tickets/${ticket.id}/rules?v=${ticket.revision}-${ticket.validated_at ?? ""}` : null, { keepPreviousData: true });
  const [text, setText] = useState("");
  const [filter, setFilter] = useState<RuleFilter>("");
  const [sort, setSort] = useState<RuleSort>("number");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  if (!ticket.rule_count) return <Panel title="Network access rules"><EmptyState title="No network rules">{ticket.last_read_at ? "The ticket names no source and destination that the Hub can read." : "They appear when the ticket has been read."}</EmptyState></Panel>;
  const shown = data && pickRules(data, text, filter, sort);
  const pages = Math.max(1, Math.ceil((shown?.length ?? 0) / PAGE));
  const here = Math.min(page, pages);
  const count = countRules(data ?? []);
  const selected = data?.find((r) => r.number === open);
  const change = <V,>(set: (v: V) => void) => (e: { target: { value: string } }) => { set(e.target.value as V); setPage(1); };
  return (
    <Panel title={`Network access rules (${ticket.rule_count})`} flush
      action={<div className="flex flex-wrap items-center gap-4 text-sm font-medium text-petrol">
        {can("data:export") && <><a href={`/api/v1/tickets/${ticket.id}/rules/export`} className="underline-offset-4 hover:underline">Download rules</a>{ticket.validated_at && <a href={`/api/v1/tickets/${ticket.id}/validation/export`} className="underline-offset-4 hover:underline">Download report</a>}</>}
      </div>}>
      <div className="space-y-3 border-b border-line p-4">
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-medium">Validation</span>
          {ticket.validation_state === "waiting" && <Badge tone="info">Running</Badge>}
          {countText(ticket.validation_counts).map(([k, n]) => <Badge key={k} tone={VALIDATION[k][0]}>{n} {VALIDATION[k][1].toLowerCase()}</Badge>)}
          <span>{verdict(ticket)}</span>
        </p>
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-medium">Entries</span>
          <Badge tone="ok">{count.complete} complete</Badge>
          {count.incomplete > 0 && <Badge tone="warn">{count.incomplete} incomplete</Badge>}
          {count.invalid > 0 && <Badge tone="critical">{count.invalid} invalid</Badge>}
          {count.related > 0 && <Badge tone="warn">{count.related} duplicate or overlapping</Badge>}
        </p>
        <div className="grid gap-3 sm:grid-cols-3">
          <TextField label="Search the rules" value={text} maxLength={100} onChange={change(setText)} />
          <SelectField label="Show" value={filter} onChange={change(setFilter)}><option value="">All rules</option><option value="complete">Complete</option><option value="incomplete">Incomplete</option><option value="invalid">Invalid</option><option value="related">Duplicate or overlapping</option><option value="ssl">With SSL bypass</option>{ORDER.map((k) => <option key={k} value={`is-${k}`}>Validation: {VALIDATION[k][1].toLowerCase()}</option>)}</SelectField>
          <SelectField label="Sort by" value={sort} onChange={change(setSort)}><option value="number">Rule number</option><option value="source">Source</option><option value="destination">Destination</option><option value="port">Port</option><option value="validation">Validation, worst first</option><option value="entry">Entry, worst first</option></SelectField>
        </div>
      </div>
      <DataTable caption="Network access rules" rows={shown?.slice((here - 1) * PAGE, here * PAGE)} rowKey={(r) => r.id} error={error} onRetry={() => mutate()} onOpen={(r) => setOpen(r.number)} openLabel={(r) => `Rule ${r.number}, details`}
        pagination={{ page: here, previous: here > 1 ? () => setPage(here - 1) : undefined, next: here < pages ? () => setPage(here + 1) : undefined, labels: ["Previous", "Next"] }}
        empty={<EmptyState title="No rule matches" />} columns={[
          { key: "number", header: "Rule", className: "whitespace-nowrap", cell: (r) => `Rule ${r.number}` },
          { key: "source", header: "Source", className: "min-w-40", cell: (r) => <Side items={r.sources} system={[r.source_system_name, r.source_system]} /> },
          { key: "destination", header: "Destination", className: "min-w-52", cell: (r) => <Side items={[...r.fqdns, ...r.destinations]} system={[r.destination_system_name, r.destination_system]} /> },
          { key: "service", header: "Protocol and port", className: "whitespace-nowrap", cell: (r) => serviceText(r) || <None /> },
          { key: "validation", header: "Validation", className: "whitespace-nowrap", cell: (r) => (r.validation_status ? <Badge tone={VALIDATION[r.validation_status][0]}>{VALIDATION[r.validation_status][1]}</Badge> : <span className="text-muted">Not yet</span>) },
          { key: "path", header: "Network path", className: "whitespace-nowrap", cell: (r) => (r.path_status ? <Badge tone={PATH[r.path_status][0]}>{PATH[r.path_status][1]}</Badge> : <span className="text-muted">Not yet</span>) },
          { key: "ssl", header: "SSL bypass", cell: (r) => (r.ssl_bypass ? <Badge tone="warn">Yes</Badge> : r.ssl_bypass === false ? "No" : <None />) },
          { key: "entry", header: "Entry and other rules", className: "min-w-52", cell: (r) => <><Badge tone={ENTRY[r.entry][0]}>{ENTRY[r.entry][1]}</Badge>{r.missing.map((m) => <span key={m} className="mt-0.5 block">{m} is missing</span>)}{r.problems.map((p) => <span key={p} className="mt-0.5 block">{p}</span>)}<span className="mt-0.5 block text-muted"><Related r={r} /></span></> },
        ]} />
      {selected && <RuleDialog r={selected} ticket={ticket} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

const None = () => <span className="text-muted">Not given</span>;

function Side({ items, system }: { items: string[]; system: string[] }) {
  const names = [...new Set(system.filter(Boolean))].join(", ");
  return <>{items.length ? items.map((i) => <span key={i} className={`block ${MONO}`}>{i}</span>) : <None />}{names && <span className="block text-muted">{names}</span>}</>;
}

function Related({ r, all }: { r: TicketRule; all?: boolean }) {
  const list = all ? r.related : r.related.slice(0, 3);
  return <>{list.map((x) => <span key={x.number} className="block">{RELATED[x.kind]} {x.number}</span>)}{list.length < r.related.length && <span className="block text-muted">and {r.related.length - list.length} more</span>}{r.elsewhere.length > 0 && <span className="block">Same traffic in {r.elsewhere.join(", ")}</span>}</>;
}

const flag = (v: boolean | null) => (v === null ? <None /> : v ? "Yes" : "No");

function RuleDialog({ r, ticket, onClose }: { r: TicketRule; ticket: Ticket; onClose: () => void }) {
  const text = (v: string) => v || <None />;
  const list = (items: string[]) => (items.length ? <span className={MONO}>{items.join(", ")}</span> : <None />);
  return (
    <Dialog title={r.code} onClose={onClose} wide>
      <div className="space-y-5">
        {(r.missing.length > 0 || r.problems.length > 0) && (
          <div className="rounded-md bg-warn-tint px-4 py-2.5 text-sm text-warn"><p className="font-semibold">To clarify with the requester</p>
            <ul className="mt-1 list-disc pl-5">{r.missing.map((m) => <li key={m}>{m} is missing</li>)}{r.problems.map((p) => <li key={p}>{p}</li>)}</ul></div>
        )}
        {r.validation_status ? <RuleReportView ticket={ticket} number={r.number} /> : <p className="text-sm text-muted">{verdict(ticket)}</p>}
        <section>
          <h3 className="mb-2 font-semibold">As the Hub understands it</h3>
          <Facts rows={[
            ["Source", list(r.sources)], ["Source system", text([r.source_system_name, r.source_system].filter(Boolean).join(", "))], ["Unable to find source system", flag(r.source_unknown)],
            ["Destination address", list(r.destinations)], ["Destination name", list(r.fqdns)], ["Destination system", text([r.destination_system_name, r.destination_system].filter(Boolean).join(", "))], ["Unable to find destination system", flag(r.destination_unknown)],
            ["Protocol and port", serviceText(r) || <None key="s" />], ["SSL bypass", flag(r.ssl_bypass)], ["Action", text(r.action)],
            ["Technical justification", r.justification ? <span key="j" className="whitespace-pre-wrap">{r.justification}</span> : <None key="j" />],
            ...(r.notes.length ? [["Notes", <ul key="n">{r.notes.map((n) => <li key={n}>{n}</li>)}</ul>] as [string, React.ReactNode]] : []),
            ...(r.related.length + r.elsewhere.length ? [["Other rules", <Related key="r" r={r} all />] as [string, React.ReactNode]] : []),
          ]} />
        </section>
        <section>
          <h3 className="mb-2 font-semibold">As written in ServiceNow</h3>
          <Facts rows={r.original.map((c) => [c.label || c.name, c.value ? <span key={c.name} className="whitespace-pre-wrap" title={c.name}>{c.value}</span> : <span key={c.name} className="text-muted">Empty</span>])} />
        </section>
      </div>
    </Dialog>
  );
}
