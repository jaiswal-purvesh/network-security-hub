"use client";

import Link from "next/link";
import useSWR from "swr";

import { CountChart } from "@/components/ui/count-chart";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { Panel } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import type { Finding, Page, RuleDetail, RuleUsage, UsageDay } from "@/lib/api/client";
import { dateTime } from "@/lib/format";

import { UsageText } from "./usage-text";

export function RuleFindings({ rule }: { rule: RuleDetail }) {
  const { data, error, mutate } = useSWR<Page<Finding>>(`/findings?rule=${rule.id}`);
  return (
    <Panel title="Findings" flush>
      <DataTable caption="Findings on this rule" rows={data?.items} rowKey={(f) => f.id} error={error} onRetry={() => mutate()} empty={<EmptyState title="No findings on this rule" />} columns={[
        { key: "what", header: "Finding", cell: (f) => <><Link href={`/rule-analysis/findings/${f.id}`} className="font-medium text-petrol underline-offset-4 hover:underline">{f.title}</Link><span className="block text-muted">{f.reason}</span></> },
        { key: "severity", header: "Severity", cell: (f) => <SeverityBadge severity={f.severity} /> },
        { key: "status", header: "Status", cell: (f) => <StatusBadge status={f.status} /> },
        { key: "since", header: "First detected", className: "whitespace-nowrap", cell: (f) => dateTime(f.first_detected_at) },
      ]} />
    </Panel>
  );
}

export function RuleUsagePanel({ ruleId }: { ruleId: string }) {
  const { data: usage } = useSWR<RuleUsage | null>(`/rule-usage/${ruleId}`);
  const { data: daily } = useSWR<UsageDay[]>(`/firewall-rules/${ruleId}/usage`);
  if (!usage) return null;
  return (
    <Panel title="Use of the rule" action={<StatusBadge status={usage.state} />}>
      <div className="grid gap-6 lg:grid-cols-2">
        <p className="text-sm"><UsageText usage={usage} /></p>
        <div>
          <CountChart title="Hits per day" kind="bar" unit="hits" points={(daily ?? []).map((d) => ({ day: d.day, value: d.gained }))} />
          <p className="mt-1 text-sm text-muted">Recorded by the Hub since its second reading of the counter, for up to 90 days.</p>
        </div>
      </div>
    </Panel>
  );
}
