"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { AnalysisTabs } from "@/components/analysis/tabs";
import { UsageText } from "@/components/analysis/usage-text";
import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { CountChart } from "@/components/ui/count-chart";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Firewall, Page, UsageRow, UsageSummary } from "@/lib/api/client";
import { ENVIRONMENTS } from "@/lib/format";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const KEYS = ["days", "result", "state", "firewall", "environment"] as const;

export default function UsagePage() {
  return <Guard permission="analysis:view"><Usage /></Guard>;
}

function Usage() {
  const url = useSearchParams();
  const [text, setText] = useState("");
  const filters = { q: useDebounced(text.trim()), ...Object.fromEntries(KEYS.map((k) => [k, url.get(k) ?? ""])) } as Record<"q" | (typeof KEYS)[number], string>;
  const list = usePages<UsageRow>("/rule-usage", filters, { refreshInterval: 60_000 });
  const { data: s } = useSWR<UsageSummary>("/rule-usage/summary", { refreshInterval: 60_000 });
  const { data: firewalls } = useSWR<Page<Firewall>>("/firewalls?limit=200");
  const go = (changes: Record<string, string>) => {
    const next = new URLSearchParams(window.location.search);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    window.history.replaceState(null, "", `/rule-analysis/usage?${next}`);
  };
  const pick = (key: (typeof KEYS)[number]) => ({ value: filters[key], onChange: (e: { target: { value: string } }) => go({ [key]: e.target.value }) });
  const number = (days: number, result: string, n: number) => <button type="button" onClick={() => go({ days: String(days), result, state: "" })} className="font-medium text-petrol tabular-nums underline-offset-4 hover:underline">{n.toLocaleString()}</button>;
  return (
    <>
      <PageHeader title="Rule Analysis" description="What the hit counters prove about each enabled rule, and where they prove nothing." />
      <AnalysisTabs />
      <div className="space-y-5">
        <p className="rounded-md bg-warn-tint px-4 py-2.5 text-sm"><strong className="font-semibold">A rule without hits is not automatically a rule to delete.</strong> It can serve disaster recovery, year-end work or an audit. Ask the owner and check the traffic log first.</p>
        <div className="grid items-start gap-5 xl:grid-cols-2">
          <Panel title="Enabled rules by period" flush>
            <DataTable caption="Enabled rules by period" rows={s?.windows} rowKey={(w) => String(w.days)} empty={<EmptyState title="No assessment yet" />} columns={[
              { key: "days", header: "Period", cell: (w) => `Last ${w.days} days` },
              { key: "used", header: "Had hits", cell: (w) => number(w.days, "used", w.used) },
              { key: "unused", header: "No hits, proven", cell: (w) => number(w.days, "unused", w.unused) },
              { key: "unknown", header: "Cannot tell", cell: (w) => number(w.days, "unknown", w.unknown) },
            ]} />
            <p className="border-t border-line px-4 py-2.5 text-sm text-muted">“Cannot tell” means that a counter was reset or a rule created within the period, or that a firewall gave no recent reading.</p>
          </Panel>
          <Panel title="Use over time">
            <CountChart title="Rules with hits, per day" kind="bar" unit="rules" points={(s?.days ?? []).map((d) => ({ day: d.day, value: d.rules }))} />
            <p className="mt-2 text-sm text-muted">Counted from the difference between two readings, so it starts with the second synchronisation.</p>
          </Panel>
        </div>
        <Panel flush>
          <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
            <TextField label="Rule, object or owner" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
            <SelectField label="Period" {...pick("days")} value={filters.days || "90"}>{[30, 60, 90, 180].map((d) => <option key={d} value={d}>Last {d} days</option>)}</SelectField>
            <SelectField label="Hits in the period" {...pick("result")}><option value="">Any</option><option value="used">Had hits</option><option value="unused">No hits, proven</option><option value="unknown">Cannot tell</option></SelectField>
            <SelectField label="History" {...pick("state")}><option value="">Any</option><option value="used">In use (last 30 days)</option><option value="previously_used">Used before</option><option value="never_used">Never used</option><option value="no_counter">No counter</option></SelectField>
            <SelectField label="Firewall" {...pick("firewall")}><option value="">Any firewall</option>{firewalls?.items.filter((f) => f.device_groups.length).map((f) => <option key={f.id} value={f.id}>{f.hostname}</option>)}</SelectField>
            <SelectField label="Environment" {...pick("environment")}><option value="">Any environment</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
          </div>
          <DataTable caption="Rule usage" rows={list.rows} rowKey={(r) => r.rule_id} error={list.error} onRetry={() => list.mutate()} pagination={{ ...list, labels: ["Previous", "Next"] }}
            empty={<EmptyState title="No rule matches these filters" />} columns={[
              { key: "rule", header: "Rule", cell: (r) => <><Link href={`/firewalls/rules/${r.rule_id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{r.rule_name}</Link>{r.data_origin !== "live" && <span className="ml-2"><StatusBadge status={r.data_origin} /></span>}<span className="block text-muted">{r.device_group}</span></> },
              { key: "state", header: "History", cell: (r) => <StatusBadge status={r.state} /> },
              { key: "proof", header: "What the counters prove", className: "min-w-72", cell: (r) => <UsageText usage={r} /> },
              { key: "hits", header: "Hits", className: "tabular-nums", cell: (r) => r.hit_count?.toLocaleString() ?? "Not known" },
              { key: "firewalls", header: "Firewalls", className: "whitespace-nowrap", cell: (r) => <>{r.firewalls.slice(0, 2).map((f) => <span key={f.id} className="block">{f.hostname}</span>)}{r.firewall_count > 2 && <span className="block text-muted">and {r.firewall_count - 2} more</span>}</> },
              { key: "owner", header: "Owner and application", cell: (r) => <>{r.owner ?? <span className="text-muted">No owner</span>}<span className="block text-muted">{r.application_name ?? "No application recorded"}</span></> },
            ]} />
        </Panel>
      </div>
    </>
  );
}
