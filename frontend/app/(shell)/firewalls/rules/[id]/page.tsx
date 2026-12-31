"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type FormEvent, type ReactNode } from "react";
import useSWR from "swr";

import { RuleFindings, RuleUsagePanel } from "@/components/analysis/rule-panels";
import { RuleAction } from "@/components/firewalls/rule-action";
import { Guard } from "@/components/guard";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Facts } from "@/components/ui/facts";
import { TextAreaField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type PolicyObject, type RuleDetail, type RuleEvent } from "@/lib/api/client";
import { dateTime, day } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePages } from "@/lib/use-pages";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";
const RULEBASE = { pre: "Pre-rule", local: "Local rule", post: "Post-rule" };

export default function RulePage() {
  return <Guard permission="policy:view"><RuleView /></Guard>;
}

function RuleView() {
  const { id } = useParams<{ id: string }>();
  const can = useCan();
  const { data: r, error, mutate } = useSWR<RuleDetail>(`/firewall-rules/${id}`, { refreshInterval: 60_000 });
  const history = usePages<RuleEvent>(`/firewall-rules/${id}/history`, {});
  if (error && !r) return <ErrorState error={error} onRetry={() => mutate()} />;
  if (!r) return <p role="status" className="text-muted">Loading</p>;
  const nat = r.kind === "nat";
  return (
    <>
      <p className="mb-2 text-sm"><Link href="/firewalls/rules" className={LINK}>All rules</Link></p>
      <PageHeader title={r.name} description={r.description || undefined}
        action={<div className="flex flex-wrap gap-2">{r.data_origin !== "live" && <StatusBadge status={r.data_origin} />}<RuleAction rule={r} /><StatusBadge status={r.enabled ? "enabled" : "disabled"} />{can("change:create") && r.kind === "security" && r.rulebase !== "local" && !r.removed_at && <Link href={`/changes/new?rule=${r.id}`} className="inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark">Request a change</Link>}</div>} />
      <div className="space-y-5">
        {r.data_origin !== "live" && <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark"><strong className="font-semibold">Simulated data.</strong> This rule does not exist on a real firewall.</p>}
        {r.removed_at && <p className="rounded-md bg-warn-tint px-4 py-2.5 text-sm">{r.integration_name} no longer holds this rule. The Hub noticed on {dateTime(r.removed_at)}.</p>}
        <div className="grid items-start gap-5 xl:grid-cols-2">
          <Panel title="Source"><Side zones={r.source_zones} names={r.sources} negated={r.negate_source} objects={r.addresses} /></Panel>
          <Panel title="Destination"><Side zones={r.destination_zones} names={r.destinations} negated={r.negate_destination} objects={r.addresses} /></Panel>
        </div>
        <div className="grid items-start gap-5 xl:grid-cols-2">
          <Panel title={nat ? "Translation" : "Traffic and action"}>
            <Facts rows={[
              ...(nat ? [
                ["Source becomes", r.translated_sources.length ? <Objects key="s" names={r.translated_sources} objects={r.addresses} /> : "Unchanged"],
                ["Destination becomes", r.translated_destinations.length ? <Objects key="d" names={r.translated_destinations} objects={r.addresses} /> : "Unchanged"],
                ["Port becomes", r.translated_port ?? "Unchanged"],
              ] as [string, ReactNode][] : [["Application", r.applications.map((a) => (a === "any" ? "Any" : a)).join(", ")]] as [string, ReactNode][]),
              ["Service", <Objects key="v" names={r.services} objects={r.service_objects} />],
              ...(nat ? [] : [["Security profile", r.security_profile ?? "None"]] as [string, ReactNode][]),
              ["Rule type", <span key="t">{nat ? `NAT, ${r.rule_type.replace("ipv", "IPv")}` : <span className="capitalize">{r.rule_type}</span>}</span>],
              ["Tags", r.tags.join(", ") || "None"],
            ]} />
            {(r.unresolved_addresses.length > 0 || r.unresolved_services.includes("application-default")) && (
              <p className="mt-4 rounded-md bg-page px-3 py-2 text-sm text-muted">Address and port search cannot look inside {[...r.unresolved_addresses, ...r.unresolved_services].join(", ")}, because the configuration holds no fixed address or port for it.</p>
            )}
          </Panel>
          <Details key={r.revision} rule={r} onSaved={() => { void mutate(); void history.mutate(); }} />
        </div>
        <Panel title="Where it is and how often it is hit" flush>
          <div className="border-b border-line p-4">
            <Facts rows={[
              ["System", r.integration_name],
              ["Place", `${RULEBASE[r.rulebase]} ${r.position} in ${r.device_group}`],
              ["UUID", <span key="u" className="font-mono text-[0.8125rem]">{r.uuid ?? "None"}</span>],
              ["Hits in total", r.hit_count === null ? "Not known" : r.hit_count.toLocaleString()],
              ["Last hit", r.hit_count === null ? "Not known" : dateTime(r.last_hit_at)],
              ["First seen by the Hub", dateTime(r.first_seen_at)],
            ]} />
            {r.hits.some((h) => h.ha_state) && <p className="mt-3 text-sm text-muted">In a high-availability pair the total uses the higher of the two numbers.</p>}
          </div>
          <DataTable caption="Hits for each firewall" rows={r.hits} rowKey={(h) => h.firewall.id} empty={<EmptyState title="No firewall receives this rule" />} columns={[
            { key: "firewall", header: "Firewall", cell: (h) => <><Link href={`/firewalls/${h.firewall.id}`} className={LINK}>{h.firewall.hostname}</Link>{h.ha_state && <span className="text-muted capitalize"> {h.ha_state}</span>}</> },
            { key: "count", header: "Hits", className: "tabular-nums", cell: (h) => h.count === null ? "Not known" : h.count.toLocaleString() },
            { key: "last", header: "Last hit", cell: (h) => h.count === null ? "Not known" : dateTime(h.last_hit_at) },
            { key: "read", header: "Counter read", cell: (h) => dateTime(h.read_at) },
          ]} />
        </Panel>
        {can("analysis:view") && <RuleFindings rule={r} />}
        {can("analysis:view") && r.enabled && !r.removed_at && <RuleUsagePanel ruleId={r.id} />}
        <Panel title="History" flush>
          <DataTable caption="History of the rule" rows={history.rows} rowKey={(e) => e.id} error={history.error} onRetry={() => history.mutate()} pagination={history}
            empty={<EmptyState title="No changes yet">The Hub compares the rule at every synchronisation, since {dateTime(r.first_seen_at)}.</EmptyState>} columns={[
              { key: "at", header: "Noticed", className: "whitespace-nowrap", cell: (e) => dateTime(e.at) },
              { key: "what", header: "What happened", className: "whitespace-nowrap", cell: (e) => <EventName event={e} /> },
              { key: "changes", header: "Changes", cell: (e) => <Changes changes={e.changes} /> },
            ]} />
        </Panel>
        {Object.keys(r.provider_attributes).length > 0 && (
          <Panel title="Other settings of the rule"><Facts rows={Object.entries(r.provider_attributes).map(([k, v]) => [k, typeof v === "string" ? v : Array.isArray(v) ? v.join(", ") : JSON.stringify(v)])} /></Panel>
        )}
      </div>
    </>
  );
}

function Side({ zones, names, negated, objects }: { zones: string[]; names: string[]; negated: boolean; objects: Record<string, PolicyObject> }) {
  return <Facts rows={[["Zone", zones.map((z) => (z === "any" ? "Any" : z)).join(", ")], [negated ? "Everything except" : "Address", <Objects key="o" names={names} objects={objects} />]]} />;
}

function Objects({ names, objects }: { names: string[]; objects: Record<string, PolicyObject> }) {
  return (
    <ul className="space-y-1.5">
      {names.map((n) => {
        const o = objects[n];
        return (
          <li key={n}>
            {n === "any" ? "Any" : o ? <Link href={`/firewalls/objects?q=${encodeURIComponent(n)}`} className={LINK}>{n}</Link> : <span className="font-mono text-[0.8125rem]">{n}</span>}
            {o && <span className="block text-muted">{o.members.length ? o.members.join(", ") : <span className="font-mono text-[0.8125rem]">{o.value}</span>}{o.value_type === "dynamic" && " (dynamic group)"}, from {o.device_group}</span>}
          </li>
        );
      })}
    </ul>
  );
}

const EVENTS: Record<RuleEvent["kind"], ["ok" | "info" | "critical" | "idle", string]> = {
  added: ["ok", "Added"], changed: ["info", "Changed"], removed: ["critical", "Removed"], returned: ["ok", "Came back"], details: ["idle", "Details edited"],
};
function EventName({ event }: { event: RuleEvent }) {
  const [tone, label] = EVENTS[event.kind];
  return <><Badge tone={tone}>{label}</Badge>{event.actor && <span className="block text-muted">by {event.actor}</span>}</>;
}

const FIELDS: Record<string, string> = { expires_on: "Expiry date", business_justification: "Business justification", enabled: "Enabled", owner: "Rule owner" };
const shown = (v: unknown): string => v === null || v === "" || (Array.isArray(v) && !v.length) ? "nothing" : Array.isArray(v) ? v.join(", ") : typeof v === "boolean" ? (v ? "yes" : "no") : String(v);
function Changes({ changes }: { changes: RuleEvent["changes"] }) {
  const all = Object.entries(changes) as [string, { before: unknown; after: unknown }][];
  if (!all.length) return <span className="text-muted">None</span>;
  return <ul className="space-y-1">{all.map(([k, c]) => <li key={k}><span className="capitalize">{FIELDS[k] ?? k.replaceAll("_", " ")}</span>: <del className="text-critical">{shown(c.before)}</del> became <ins className="text-ok no-underline">{shown(c.after)}</ins></li>)}</ul>;
}

function Details({ rule, onSaved }: { rule: RuleDetail; onSaved: () => void }) {
  const may = useCan()("inventory:edit") && !rule.removed_at;
  const toast = useToast();
  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState({ owner: rule.owner ?? "", application_name: rule.application_name ?? "", expires_on: rule.expires_on ?? "", business_justification: rule.business_justification ?? "" });
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });
  const save = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try {
      await api(`/firewall-rules/${rule.id}/details`, { method: "PUT", version: rule.revision, body: { owner: form.owner || null, application_name: form.application_name || null, expires_on: form.expires_on || null, business_justification: form.business_justification || null } });
      toast("Rule details saved"); setEditing(false); onSaved();
    } catch (err) { setProblem(errorText(err)); }
    setBusy(false);
  };
  return (
    <Panel title="Ownership" action={may && !editing && <Button onClick={() => setEditing(true)}>Edit</Button>}>
      {editing ? (
        <form onSubmit={save} className="space-y-4">
          <TextField label="Rule owner" maxLength={200} value={form.owner} onChange={set("owner")} />
          <TextField label="Application name" maxLength={200} value={form.application_name} onChange={set("application_name")} />
          <TextField label="Expiry date" type="date" value={form.expires_on} onChange={set("expires_on")} hint="A reminder in the Hub. The firewall does not stop the rule on this date." />
          <TextAreaField label="Business justification" rows={3} maxLength={2000} className="!font-sans" value={form.business_justification} onChange={set("business_justification")} />
          <InlineError>{problem}</InlineError>
          <div className="flex gap-2"><Button type="submit" variant="primary" busy={busy}>Save details</Button><Button onClick={() => setEditing(false)}>Cancel</Button></div>
        </form>
      ) : (
        <>
          <Facts rows={[["Rule owner", rule.owner ?? "Not set"], ["Application name", rule.application_name ?? "Not set"], ["Expiry date", rule.expires_on ? day(rule.expires_on) : "None"], ["Business justification", rule.business_justification ?? "Not set"]]} />
          <p className="mt-4 text-sm text-muted">Kept in the Hub. Nothing is written to the firewall.</p>
        </>
      )}
    </Panel>
  );
}
