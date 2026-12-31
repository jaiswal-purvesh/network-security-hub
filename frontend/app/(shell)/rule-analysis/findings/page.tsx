"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { AssessButton } from "@/components/analysis/assess-button";
import { AnalysisTabs } from "@/components/analysis/tabs";
import { Guard } from "@/components/guard";
import { SEVERITY_LABEL, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Finding, Firewall, Page, SecurityCheck } from "@/lib/api/client";
import { dateTime, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const KEYS = ["severity", "status", "check", "firewall", "environment", "assignee"] as const;
const STATUSES = [["active", "All open work"], ["open", "Open"], ["under_review", "Under review"], ["remediation_requested", "Remediation requested"], ["exception_requested", "Exception requested"], ["accepted", "Risk accepted"], ["fixed", "Fixed, to validate"], ["closed", "Closed"]];

export default function FindingsPage() {
  return <Guard permission="analysis:view"><Findings /></Guard>;
}

function Findings() {
  const url = useSearchParams();
  const can = useCan();
  const [text, setText] = useState(url.get("q") ?? "");
  const filters = { q: useDebounced(text.trim()), ...Object.fromEntries(KEYS.map((k) => [k, url.get(k) ?? ""])) } as Record<"q" | (typeof KEYS)[number], string>;
  const list = usePages<Finding>("/findings", filters, { refreshInterval: 60_000 });
  const query = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const { data: count } = useSWR<{ count: number }>(`/findings/count?${query}`);
  const { data: checks } = useSWR<SecurityCheck[]>("/assessment/checks");
  const { data: firewalls } = useSWR<Page<Firewall>>("/firewalls?limit=200");
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(window.location.search);
    if (value) next.set(key, value); else next.delete(key);
    window.history.replaceState(null, "", `/rule-analysis/findings?${next}`);
  };
  const pick = (key: (typeof KEYS)[number]) => ({ value: filters[key], onChange: (e: { target: { value: string } }) => set(key, e.target.value) });
  return (
    <>
      <PageHeader title="Rule Analysis" description="One entry for each problem on each rule. It keeps its number and history through every assessment."
        action={<div className="flex flex-wrap gap-2"><AssessButton />{can("data:export") && <a href={`/api/v1/findings/export?${query}`} className="inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark">Download Excel</a>}</div>} />
      <AnalysisTabs />
      <Panel flush>
        <div className="space-y-3 border-b border-line p-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 2xl:grid-cols-7">
            <TextField label="Rule, finding, ticket or owner" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
            <SelectField label="Severity" {...pick("severity")}><option value="">Any severity</option>{Object.entries(SEVERITY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            <SelectField label="Status" {...pick("status")}><option value="">Any status</option>{STATUSES.map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            <SelectField label="Check" {...pick("check")}><option value="">Any check</option>{checks?.map((c) => <option key={c.code} value={c.code}>{c.title}</option>)}</SelectField>
            <SelectField label="Firewall" {...pick("firewall")}><option value="">Any firewall</option>{firewalls?.items.filter((f) => f.device_groups.length).map((f) => <option key={f.id} value={f.id}>{f.hostname}</option>)}</SelectField>
            <SelectField label="Environment" {...pick("environment")}><option value="">Any environment</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            <SelectField label="Assigned to" {...pick("assignee")}><option value="">Anyone</option><option value="me">Me</option><option value="none">Nobody</option></SelectField>
          </div>
          {count && <p role="status" className="text-sm font-medium">{count.count.toLocaleString()} {count.count === 1 ? "finding" : "findings"}</p>}
        </div>
        <DataTable caption="Findings" rows={list.rows} rowKey={(f) => f.id} error={list.error} onRetry={() => list.mutate()} pagination={{ ...list, labels: ["Previous", "Next"] }}
          empty={<EmptyState title={query.size ? "No finding matches these filters" : "No findings"}>{!query.size && "Either every rule passed, or no assessment has run yet."}</EmptyState>} columns={[
            { key: "code", header: "Finding", className: "whitespace-nowrap", cell: (f) => <Link href={`/rule-analysis/findings/${f.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{f.code}</Link> },
            { key: "severity", header: "Severity", cell: (f) => <SeverityBadge severity={f.severity} /> },
            { key: "what", header: "Problem", className: "min-w-64", cell: (f) => <><span className="font-medium">{f.title}</span><span className="block text-muted">{f.reason}</span></> },
            { key: "rule", header: "Rule", className: "whitespace-nowrap", cell: (f) => <>{can("policy:view") ? <Link href={`/firewalls/rules/${f.rule_id}`} className="text-petrol underline-offset-4 hover:underline">{f.rule_name}</Link> : f.rule_name}<span className="block text-muted">{f.device_group}{f.rule_removed && ", removed"}</span></> },
            { key: "firewalls", header: "Firewalls", className: "whitespace-nowrap", cell: (f) => <>{f.firewalls.slice(0, 2).map((x) => <span key={x.id} className="block">{x.hostname}</span>)}{f.firewall_count > 2 && <span className="block text-muted">and {f.firewall_count - 2} more</span>}{f.firewall_count === 0 && "None"}</> },
            { key: "status", header: "Status", cell: (f) => <StatusBadge status={f.status} /> },
            { key: "assignee", header: "Assigned to", cell: (f) => f.assignee?.display_name ?? <span className="text-muted">Nobody</span> },
            { key: "first", header: "First detected", className: "whitespace-nowrap", cell: (f) => dateTime(f.first_detected_at) },
            { key: "last", header: "Last detected", className: "whitespace-nowrap", cell: (f) => dateTime(f.last_detected_at) },
          ]} />
      </Panel>
    </>
  );
}
