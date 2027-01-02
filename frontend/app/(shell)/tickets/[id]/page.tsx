"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useState, type FormEvent, type ReactNode } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { NetworkRules } from "@/components/tickets/network-rules";
import { Badge, ChangeBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { Facts } from "@/components/ui/facts";
import { TextAreaField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Ticket } from "@/lib/api/client";
import { dateTime, day, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { FETCH, isMovingTicket, NOTE, service, TICKET_STATUS, ticketEvent } from "@/lib/tickets";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";
// Later steps rest on the result, so it no longer changes there.
const VALIDATING: Ticket["status"][] = ["details_retrieved", "pending_validation", "validation_passed", "validation_failed", "on_hold"];

export default function TicketPage() {
  return <Guard permission="ticket:view"><TicketView /></Guard>;
}

function TicketView() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const toast = useToast();
  const can = useCan();
  const { data: t, error, mutate } = useSWR<Ticket>(`/tickets/${id}`, { refreshInterval: (latest?: Ticket) => (isMovingTicket(latest) ? 2_000 : 30_000) });
  const [busy, setBusy] = useState(false);
  const [holding, setHolding] = useState(false);
  if (error && !t) return <ErrorState error={error} onRetry={() => mutate()} />;
  if (!t) return <p role="status" className="text-muted">Loading</p>;
  const act = async (done: string, path: string, version?: number) => {
    setBusy(true);
    try { await mutate(await api<Ticket>(`/tickets/${id}/${path}`, { method: "POST", version }), { revalidate: false }); toast(done); } catch (e) { toast(errorText(e)); }
    setBusy(false);
  };
  const validate = async () => {
    setBusy(true);
    try { await api(`/tickets/${id}/validate`, { method: "POST" }); await mutate(); toast("Checking the network rules"); } catch (e) { toast(errorText(e)); }
    setBusy(false);
  };
  const remove = async () => {
    setBusy(true);
    try { await api(`/tickets/${id}`, { method: "DELETE" }); toast("Ticket number removed"); router.replace("/tickets"); } catch (e) { toast(errorText(e)); setBusy(false); }
  };
  const list = (items: string[]) => (items.length ? <span className="font-mono text-[0.8125rem] break-words">{items.join(", ")}</span> : <None />);
  return (
    <>
      <p className="mb-2 text-sm"><Link href="/tickets" className={LINK}>All tickets</Link></p>
      <PageHeader title={`${t.number}${t.application ? `: ${t.application}` : ""}`} description={t.short_description || undefined}
        action={<div className="flex flex-wrap items-center gap-2">
          {t.data_origin !== "live" && <StatusBadge status={t.data_origin} />}<Badge tone={TICKET_STATUS[t.status][0]}>{TICKET_STATUS[t.status][1]}</Badge>
          {can("ticket:manage") && <>
            <Button busy={busy || t.fetch_state === "waiting"} onClick={() => act("Reading the ticket again", "refresh")}>Read again</Button>
            {t.rule_count > 0 && VALIDATING.includes(t.status) && <Button busy={busy || t.validation_state === "waiting"} onClick={validate}>Validate again</Button>}
            {t.can_hold && <Button onClick={() => setHolding(true)}>Put on hold</Button>}
            {t.status === "on_hold" && <Button variant="primary" busy={busy} onClick={() => act("The work continues", "resume", t.revision)}>Continue</Button>}
            {t.can_remove && t.fetch_state !== "waiting" && <Button variant="danger" busy={busy} onClick={remove}>Remove number</Button>}
          </>}
        </div>} />
      <div className="space-y-5">
        {t.data_origin !== "live" && <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark"><strong className="font-semibold">Simulated data.</strong> This ticket comes from the simulated ServiceNow. Work notes go there and nowhere else.</p>}
        {t.status === "on_hold" && <p className="rounded-md bg-warn-tint px-4 py-2.5 text-sm text-warn"><strong className="font-semibold">On hold.</strong> {t.hold_reason}</p>}
        {t.fetch_error && <p role="alert" className="rounded-md bg-critical-tint px-4 py-2.5 text-sm text-critical">{t.fetch_error}{t.fetch_state === "waiting" && " The Hub tries again."}{t.last_read_at && ` The details below were read ${dateTime(t.last_read_at)}.`}</p>}
        {(t.missing.length > 0 || t.problems.length > 0) && t.last_read_at && (
          <div className="rounded-md bg-warn-tint px-4 py-2.5 text-sm text-warn">
            <p className="font-semibold">The requester has to clarify this before the change can be planned</p>
            <ul className="mt-1 list-disc pl-5">{t.missing.map((m) => <li key={m}>{m} is missing</li>)}{t.problems.map((p) => <li key={p}>{p}</li>)}</ul>
          </div>
        )}
        <NetworkRules ticket={t} />
        <div className="grid items-start gap-5 xl:grid-cols-[3fr_2fr]">
          <div className="min-w-0 space-y-5">
            <Panel title="Request">
              <Facts rows={[
                ...(t.sources.length || t.destinations.length ? [["Source", list(t.sources)], ["Source network", t.source_network || <None />], ["Destination", list(t.destinations)], ["Destination network", t.destination_network || <None />], ["Protocol and port", service(t)]] : []),
                ["Environment", t.environment ? ENVIRONMENTS[t.environment] : <None />],
                ["Start date", t.start_on ? day(t.start_on) : <None />], ["End date", t.end_on ? day(t.end_on) : "None, permanent access"],
                ["Business justification", t.business_justification ? <span className="whitespace-pre-wrap">{t.business_justification}</span> : <None />],
                ["Additional requirements", t.additional_requirements ? <span className="whitespace-pre-wrap">{t.additional_requirements}</span> : <None />],
              ] as [string, ReactNode][]} />
            </Panel>
            <Notes t={t} onDone={(n) => mutate(n, { revalidate: false })} />
            <Panel title="History with ServiceNow" flush>
              <DataTable caption="History of the ticket" rows={t.events} rowKey={(e) => e.id} empty={<EmptyState title="Nothing yet" />} columns={[
                { key: "at", header: "When", className: "whitespace-nowrap", cell: (e) => dateTime(e.at) },
                { key: "who", header: "Who", className: "whitespace-nowrap", cell: (e) => e.actor ?? "The Hub" },
                { key: "what", header: "What", cell: (e) => <><span className={`font-medium ${e.outcome === "failed" ? "text-critical" : ""}`}>{ticketEvent(e)}</span>{e.detail && <span className="mt-0.5 block whitespace-pre-wrap">{e.detail}</span>}
                  {e.changes.map((c) => <span key={c.field} className="mt-0.5 block">{c.field}: <span className="text-muted line-through">{c.before || "empty"}</span> {c.after || "empty"}</span>)}</> },
              ]} />
            </Panel>
          </div>
          <div className="min-w-0 space-y-5">
            <Panel title="Ticket">
              <Facts rows={[
                ["Status in ServiceNow", t.servicenow_state || <None />], ["Request", t.request_number || <None />], ["Requested by", <>{t.requested_by || <None />}{t.requested_by_email && <span className="block text-muted">{t.requested_by_email}</span>}</>],
                ["Assignment group", t.assignment_group || <None />], ["Business criticality", t.criticality || <None />], ["ServiceNow", t.servicenow],
                ["Read", <span key="r" className="flex flex-wrap items-center gap-2"><Badge tone={FETCH[t.fetch_state][0]}>{FETCH[t.fetch_state][1]}</Badge>{dateTime(t.last_read_at)}</span>],
                ["Added", <>{dateTime(t.created_at)} by {t.added_by}</>],
              ] as [string, ReactNode][]} />
            </Panel>
            <Panel title="Firewall rules and changes">
              {t.rules.length + t.changes.length === 0 ? <p className="text-sm text-muted">No firewall rule and no change request names this ticket.</p> : (
                <ul className="space-y-2 text-sm">
                  {t.rules.map((r) => <li key={r.id}>Rule <Link href={`/firewalls/rules/${r.id}`} className={LINK}>{r.name}</Link> in {r.device_group}{!r.enabled && ", disabled"}</li>)}
                  {t.changes.map((c) => <li key={c.id} className="flex flex-wrap items-center gap-2">Change <Link href={`/changes/${c.id}`} className={LINK}>{c.code}</Link> in {c.device_group} <ChangeBadge status={c.status} /></li>)}
                </ul>
              )}
            </Panel>
            {t.original.length > 0 && (
              <Panel title="As ServiceNow shows it">
                <Facts rows={t.original.filter((o) => o.value).map((o) => [o.label, <span key={o.code} className="whitespace-pre-wrap" title={o.source}>{o.value}</span>])} />
                {t.original.some((o) => !o.value) && <p className="mt-3 text-sm text-muted">Empty: {t.original.filter((o) => !o.value).map((o) => o.label).join(", ")}.</p>}
              </Panel>
            )}
          </div>
        </div>
      </div>
      {holding && <Hold t={t} onClose={() => setHolding(false)} onDone={(n) => mutate(n, { revalidate: false })} />}
    </>
  );
}

const None = () => <span className="text-muted">Not given</span>;

function Hold({ t, onClose, onDone }: { t: Ticket; onClose: () => void; onDone: (n: Ticket) => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try { onDone(await api<Ticket>(`/tickets/${t.id}/hold`, { method: "POST", version: t.revision, body: { reason } })); onClose(); } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <Dialog title={`Put ${t.number} on hold`} onClose={onClose}>
      <form className="space-y-4" onSubmit={send}>
        <TextAreaField label="Why" required minLength={3} maxLength={500} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} hint="The ticket in ServiceNow does not change. Write a work note if others there have to know." />
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>Put on hold</Button>
      </form>
    </Dialog>
  );
}

function Notes({ t, onDone }: { t: Ticket; onDone: (n: Ticket) => void }) {
  const can = useCan()("ticket:comment");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const send = async (path: string, body?: { body: string }) => {
    setBusy(true); setProblem("");
    try { onDone(await api<Ticket>(`/tickets/${t.id}/${path}`, { method: "POST", body })); if (body) setText(""); } catch (e) { setProblem(errorText(e)); }
    setBusy(false);
  };
  if (!can && t.comments.length === 0) return null;
  return (
    <Panel title="Work notes from the Hub">
      <div className="space-y-4">
        {can && (t.notes_blocked ? <p className="text-sm text-muted">{t.notes_blocked}</p> : (
          <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void send("comments", { body: text }); }}>
            <TextAreaField label="Write a work note" className="font-sans" rows={3} required minLength={3} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)}
              hint="It appears in ServiceNow with your name. Work notes are internal: the requester does not see them. The ticket stays open." />
            <Button type="submit" busy={busy} disabled={text.trim().length < 3}>Send work note</Button>
          </form>
        ))}
        <InlineError>{problem}</InlineError>
        {t.comments.length > 0 && (
          <ul className="divide-y divide-line border-t border-line">
            {t.comments.map((c) => (
              <li key={c.id} className="py-3 text-sm">
                <p className="flex flex-wrap items-center gap-2"><span className="font-medium">{c.author}</span><span className="text-muted">{dateTime(c.created_at)}</span><Badge tone={NOTE[c.state][0]}>{NOTE[c.state][1]}</Badge><span className="font-mono text-[0.8125rem] text-muted">{c.reference}</span></p>
                <p className="mt-1 whitespace-pre-wrap">{c.body}</p>
                {c.error && c.state !== "sent" && <p className="mt-1 text-critical">{c.error}{c.state === "waiting" && " The Hub tries again."}</p>}
                {can && c.state === "failed" && <Button className="mt-2" busy={busy} onClick={() => send(`comments/${c.id}/retry`)}>Send again</Button>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Panel>
  );
}
