"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Names } from "@/components/firewalls/names";
import { RuleAction } from "@/components/firewalls/rule-action";
import { SimulatedNotice } from "@/components/firewalls/summary";
import { FirewallTabs } from "@/components/firewalls/tabs";
import { Guard } from "@/components/guard";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { CheckboxField, SelectField, TextField } from "@/components/ui/form";
import { FigureStrip, PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Firewall, Page, Rule, RuleSummary, Scope } from "@/lib/api/client";
import { dateTime, day, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePages } from "@/lib/use-pages";

const TEXT = ["q", "source", "destination", "port", "application"] as const;
const CHOICES = ["kind", "firewall", "scope", "environment", "action", "enabled", "usage", "expired", "removed", "include_any"] as const;
const LINK = "font-medium text-petrol underline-offset-4 hover:underline";
const RULE_TYPES: Record<string, string> = { universal: "Universal", intrazone: "Intrazone", interzone: "Interzone", ipv4: "IPv4", nat64: "NAT64", nptv6: "NPTv6" };
type Texts = Record<(typeof TEXT)[number], string>;

export default function RulesPage() {
  return <Guard permission="policy:view"><Rules /></Guard>;
}

function Rules() {
  const url = useSearchParams();
  const can = useCan();
  const filters = Object.fromEntries([...TEXT, ...CHOICES].map((k) => [k, url.get(k) ?? ""])) as Record<(typeof TEXT)[number] | (typeof CHOICES)[number], string>;
  // A search starts on Enter or the button: a half-typed address is not an address.
  const [text, setText] = useState<Texts>(() => Object.fromEntries(TEXT.map((k) => [k, filters[k]])) as Texts);
  const [withoutAny, setWithoutAny] = useState(filters.include_any === "false");
  const list = usePages<Rule>("/firewall-rules", filters, { refreshInterval: 60_000 });
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const filtered = [...query].length > 0;
  const { data: count } = useSWR<{ count: number }>(filtered && !list.error ? `/firewall-rules/count?${query}` : null);
  const { data: summary } = useSWR<RuleSummary>("/firewall-rules/summary", { refreshInterval: 60_000 });
  const { data: scopes } = useSWR<Scope[]>("/scopes");
  const { data: firewalls } = useSWR<Page<Firewall>>("/firewalls?limit=200");

  const go = (changes: Record<string, string>) => {
    // Read from the address bar: it is already up to date when two filters change right after each other.
    const next = new URLSearchParams(window.location.search);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    window.history.replaceState(null, "", `/firewalls/rules?${next}`);
  };
  const search = (e: FormEvent) => { e.preventDefault(); go(Object.fromEntries(TEXT.map((k) => [k, text[k].trim()]))); };
  const clear = () => { setText({ q: "", source: "", destination: "", port: "", application: "" }); setWithoutAny(false); window.history.replaceState(null, "", "/firewalls/rules"); };
  const field = (key: keyof Texts) => ({ value: text[key], onChange: (e: { target: { value: string } }) => setText({ ...text, [key]: e.target.value }) });
  const total = summary ? summary.security + summary.nat : 0;

  return (
    <>
      <PageHeader title="Firewall Management" description="Security and NAT rules from every connected system, in the order a firewall evaluates them. The Hub only reads them."
        action={can("data:export") && <a href={`/api/v1/firewall-rules/export?${query}`} className="inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark">Download Excel</a>} />
      <FirewallTabs />
      <div className="space-y-5">
        {summary && total > 0 && (
          <>
            <SimulatedNotice count={summary.simulated} total={total} what="rules" />
            <FigureStrip figures={[
              { label: "Security rules", value: <Link className="hover:text-petrol hover:underline" href="/firewalls/rules?kind=security">{summary.security.toLocaleString()}</Link>, note: `${summary.nat.toLocaleString()} NAT rules` },
              { label: "Enabled, never hit", value: <Link className="hover:text-petrol hover:underline" href="/firewalls/rules?usage=never&enabled=true">{summary.never_hit.toLocaleString()}</Link>, note: "Since the counters were last reset" },
              { label: "Disabled", value: <Link className="hover:text-petrol hover:underline" href="/firewalls/rules?enabled=false">{summary.disabled.toLocaleString()}</Link> },
              { label: "Past their expiry date", value: <Link className="hover:text-petrol hover:underline" href="/firewalls/rules?expired=true">{summary.expired.toLocaleString()}</Link>, note: "Dates entered in the Hub" },
            ]} />
          </>
        )}
        <Panel flush>
          <form onSubmit={search} className="space-y-3 border-b border-line p-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-[2fr_1fr_1fr_1fr_1fr_auto]">
              <TextField label="Name, UUID, object, tag, owner or description" maxLength={100} {...field("q")} />
              <TextField label="Source address" maxLength={100} placeholder="10.1.2.3 or 10.1.0.0/16" {...field("source")} />
              <TextField label="Destination address" maxLength={100} placeholder="10.1.2.3 or 10.1.0.0/16" {...field("destination")} />
              <TextField label="Port" maxLength={50} placeholder="443 or udp/53" {...field("port")} />
              <TextField label="Application" maxLength={100} placeholder="ssl" {...field("application")} />
              <div className="flex items-end gap-2"><Button type="submit" variant="primary">Search</Button>{filtered && <Button onClick={clear}>Clear all</Button>}</div>
            </div>
            <CheckboxField label="Leave out rules that match only because they say “any”" checked={withoutAny} onChange={(e) => { setWithoutAny(e.target.checked); go({ include_any: e.target.checked ? "false" : "" }); }}
              hint={summary && (summary.unresolved_addresses > 0 || summary.unresolved_services > 0)
                ? `Address search looks inside objects and groups. ${summary.unresolved_addresses} rules use names without a fixed address, and ${summary.unresolved_services} use application-default ports. Those parts cannot be searched by address or port.`
                : "Address search looks inside objects and groups."} />
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 2xl:grid-cols-7">
              <SelectField label="Policy" value={filters.kind} onChange={(e) => go({ kind: e.target.value })}><option value="">Security and NAT</option><option value="security">Security</option><option value="nat">NAT</option></SelectField>
              <SelectField label="Firewall" value={filters.firewall} onChange={(e) => go({ firewall: e.target.value })}>
                <option value="">Any firewall</option>{firewalls?.items.filter((f) => f.device_groups.length).map((f) => <option key={f.id} value={f.id}>{f.hostname}</option>)}
              </SelectField>
              <SelectField label="Written in" value={filters.scope} onChange={(e) => go({ scope: e.target.value })}>
                <option value="">Any device group</option>{scopes?.map((s) => <option key={s.id} value={s.id}>{s.kind === "device_group" ? s.name : `${s.integration_name}: ${s.name}`}</option>)}
              </SelectField>
              <SelectField label="Environment" value={filters.environment} onChange={(e) => go({ environment: e.target.value })}>
                <option value="">Any environment</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </SelectField>
              <SelectField label="Action" value={filters.action} onChange={(e) => go({ action: e.target.value })}><option value="">Any action</option><option value="allow">Allow</option><option value="deny">Deny, drop or reset</option></SelectField>
              <SelectField label="Use" value={filters.usage} onChange={(e) => go({ usage: e.target.value })}><option value="">Any use</option><option value="used">Has hits</option><option value="never">Never hit</option><option value="unknown">Not known</option></SelectField>
              <SelectField label="Status" value={filters.removed ? "removed" : filters.expired ? "expired" : filters.enabled}
                onChange={(e) => go({ enabled: ["true", "false"].includes(e.target.value) ? e.target.value : "", removed: e.target.value === "removed" ? "true" : "", expired: e.target.value === "expired" ? "true" : "" })}>
                <option value="">Any status</option><option value="true">Enabled</option><option value="false">Disabled</option><option value="expired">Past expiry date</option><option value="removed">Removed rules</option>
              </SelectField>
            </div>
            {filtered && count && <p role="status" className="text-sm font-medium">{count.count.toLocaleString()} {count.count === 1 ? "rule matches" : "rules match"}</p>}
          </form>
          <DataTable caption="Firewall rules" rows={list.error ? undefined : list.rows} rowKey={(r) => r.id} error={list.error} onRetry={() => list.mutate()} pagination={{ ...list, labels: ["Previous", "Next"] }}
            empty={filtered ? <EmptyState title="No rule matches this search" /> : <EmptyState title="No rules yet">They appear after the first synchronisation with a Panorama or a standalone firewall.</EmptyState>}
            columns={[
              { key: "name", header: "Rule", className: "min-w-56", cell: (r) => <>
                <Link href={`/firewalls/rules/${r.id}`} className={LINK}>{r.name}</Link>
                {!r.enabled && <span className="ml-2"><StatusBadge status="disabled" /></span>}{r.removed_at && <span className="ml-2"><Badge>Removed</Badge></span>}
                {r.description && <span className="mt-0.5 line-clamp-2 block text-muted">{r.description}</span>}
                {r.uuid && <span className="mt-0.5 block font-mono text-xs text-muted">{r.uuid}</span>}</> },
              { key: "action", header: "Action", cell: (r) => <RuleAction rule={r} /> },
              { key: "hits", header: "Hits", className: "whitespace-nowrap tabular-nums", cell: (r) => r.hit_count === null ? <span className="text-muted">Not known</span> : r.hit_count === 0 ? "Never hit" : <>{r.hit_count.toLocaleString()}<span className="block text-muted">{dateTime(r.last_hit_at)}</span></> },
              { key: "where", header: "Firewalls", className: "min-w-40", cell: (r) => <>
                {r.firewalls.slice(0, 2).map((f) => <span key={f.id} className="block">{f.hostname}</span>)}
                {r.firewall_count > 2 && <span className="block text-muted">and {r.firewall_count - 2} more</span>}
                {r.firewall_count === 0 && <span className="text-muted">None</span>}
                <span className="mt-0.5 block text-muted">{r.device_group}, {r.rulebase === "local" ? "local rule" : `${r.rulebase}-rule`} {r.position}</span></> },
              { key: "type", header: "Type", cell: (r) => <>{r.kind === "nat" ? "NAT" : "Security"}<span className="block text-muted">{RULE_TYPES[r.rule_type] ?? r.rule_type}</span></> },
              { key: "source", header: "Source", className: "min-w-40", cell: (r) => <><Names of={r.sources} negated={r.negate_source} mono /><span className="block text-muted">Zone: {r.source_zones.join(", ")}</span></> },
              { key: "destination", header: "Destination", className: "min-w-40", cell: (r) => <><Names of={r.destinations} negated={r.negate_destination} mono /><span className="block text-muted">Zone: {r.destination_zones.join(", ")}</span>
                {r.translated_destinations.length > 0 && <span className="block">To {r.translated_destinations.join(", ")}{r.translated_port && `, port ${r.translated_port}`}</span>}
                {r.translated_sources.length > 0 && <span className="block">Source becomes {r.translated_sources.join(", ")}</span>}</> },
              { key: "application", header: "Application", cell: (r) => r.kind === "nat" ? <span className="text-muted">None</span> : <Names of={r.applications} /> },
              { key: "service", header: "Service", cell: (r) => <Names of={r.services} /> },
              { key: "profile", header: "Security profile", cell: (r) => r.security_profile ?? <span className="text-muted">None</span> },
              { key: "owner", header: "Owner", className: "min-w-32", cell: (r) => <>{r.owner ?? <span className="text-muted">Not set</span>}{r.application_name && <span className="block text-muted">{r.application_name}</span>}</> },
              { key: "expiry", header: "Expiry date", className: "whitespace-nowrap", cell: (r) => r.expires_on ? day(r.expires_on) : <span className="text-muted">None</span> },
            ]} />
        </Panel>
      </div>
    </>
  );
}
