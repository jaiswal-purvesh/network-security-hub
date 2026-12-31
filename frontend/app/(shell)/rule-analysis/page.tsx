"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import useSWR from "swr";

import { AssessButton } from "@/components/analysis/assess-button";
import { SeverityTable } from "@/components/analysis/severity-table";
import { AnalysisTabs } from "@/components/analysis/tabs";
import { SimulatedNotice } from "@/components/firewalls/summary";
import { Guard } from "@/components/guard";
import { SEVERITY_LABEL } from "@/components/ui/badge";
import { CountChart, niceMax } from "@/components/ui/count-chart";
import { FigureStrip, PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { AssessmentSummary, RuleSummary, SecurityCheck, TrendPoint } from "@/lib/api/client";
import { dateTime, ENVIRONMENTS } from "@/lib/format";
import { useCan, useSession } from "@/lib/session";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";

export default function RuleAnalysisPage() {
  return <Guard permission="analysis:view"><Overview /></Guard>;
}

function Overview() {
  const can = useCan();
  const { limited_to } = useSession();
  const { data: s, error, mutate } = useSWR<AssessmentSummary>("/assessment/summary", { refreshInterval: 15_000 });
  const { data: trend } = useSWR<TrendPoint[]>("/assessment/trend?days=90", { refreshInterval: 60_000 });
  const { data: checks } = useSWR<SecurityCheck[]>("/assessment/checks");
  const { data: rules } = useSWR<RuleSummary>(can("policy:view") ? "/firewall-rules/summary" : null);
  const findings = (query: string, value: number): ReactNode => <Link href={`/rule-analysis/findings?status=active&${query}`} className="hover:text-petrol hover:underline">{value.toLocaleString()}</Link>;
  const waiting = s ? (s.status.fixed ?? 0) : 0;
  return (
    <>
      <PageHeader title="Rule Analysis" description="Security risks in the collected firewall rules, with the evidence for each one. Assessed after every synchronisation and at least once a day." action={<AssessButton />} />
      <AnalysisTabs />
      {error && !s ? <ErrorState error={error} onRetry={() => mutate()} /> : !s ? <p role="status" className="text-muted">Loading</p> : !s.assessed_at ? (
        <Panel><EmptyState title="No assessment yet">The first one runs on its own within about two minutes after the firewall rules have been read.</EmptyState></Panel>
      ) : (
        <div className="space-y-5">
          {rules && <SimulatedNotice count={rules.simulated} total={rules.security + rules.nat} what="rules" />}
          <FigureStrip figures={[
            { label: "Firewall rules", value: can("policy:view") ? <Link href="/firewalls/rules" className="hover:text-petrol hover:underline">{s.rules.toLocaleString()}</Link> : s.rules.toLocaleString(), note: `Assessed ${dateTime(s.assessed_at)}` },
            { label: "Critical findings", value: findings("severity=critical", s.severity.critical ?? 0) },
            { label: "High-risk findings", value: findings("severity=high", s.severity.high ?? 0) },
            { label: "No hits in 90 days", value: <Link href="/rule-analysis/usage?days=90&result=unused" className="hover:text-petrol hover:underline">{s.unused_90_days.toLocaleString()}</Link>, note: "Proven by complete counters" },
            { label: "Duplicate rules", value: findings("check=duplicate", s.check.duplicate ?? 0), note: `${s.check.shadowed ?? 0} more are shadowed` },
            { label: "Rules without an owner", value: findings("check=no-owner", s.check["no-owner"] ?? 0) },
            { label: "Expired rules", value: findings("check=expired", s.check.expired ?? 0) },
            { label: "Fixed, to validate", value: <Link href="/rule-analysis/findings?status=fixed" className="hover:text-petrol hover:underline">{waiting.toLocaleString()}</Link>, note: `${s.status.accepted ?? 0} accepted risks` },
          ]} />
          <div className="grid items-start gap-5 xl:grid-cols-2">
            <Panel title="Open findings by firewall" flush><SeverityTable caption="Open findings by firewall" first="Firewall" rows={s.firewalls.slice(0, 15).map((f) => ({ key: f.id, name: f.hostname, query: `firewall=${f.id}`, severity: f.severity }))} />
              <p className="border-t border-line px-4 py-2.5 text-sm text-muted">{s.firewalls.length > 15 && `The 15 of ${s.firewalls.length} firewalls with the most severe findings. `}A rule that reaches several firewalls counts on each of them.</p></Panel>
            <div className="min-w-0 space-y-5">
              <Panel title="Open findings by environment" flush><SeverityTable caption="Open findings by environment" first="Environment" rows={s.environments.map((e) => ({ key: e.environment ?? "none", name: e.environment ? ENVIRONMENTS[e.environment]! : "Not set", query: e.environment ? `environment=${e.environment}` : "", severity: e.severity }))} /></Panel>
              <Panel title="Open findings by check" flush>
                <ul className="divide-y divide-line text-sm">
                  {checks?.filter((c) => s.check[c.code]).sort((a, b) => s.check[b.code]! - s.check[a.code]!).map((c) => (
                    <li key={c.code} className="flex justify-between gap-4 px-4 py-2"><Link href={`/rule-analysis/findings?status=active&check=${c.code}`} className={LINK}>{c.title}</Link><span className="tabular-nums">{s.check[c.code]!.toLocaleString()}</span></li>
                  ))}
                </ul>
              </Panel>
            </div>
          </div>
          {/* The stored numbers cover all firewalls, so they are not for someone with a limit. */}
          {!limited_to && <Trend points={trend ?? []} />}
        </div>
      )}
    </>
  );
}

function Trend({ points }: { points: TrendPoint[] }) {
  const levels = ["critical", "high", "medium", "low"] as const;
  const top = (a: "critical" | "medium", b: "high" | "low") => niceMax(Math.max(0, ...points.flatMap((p) => [p.severity[a] ?? 0, p.severity[b] ?? 0])));
  const max = { critical: top("critical", "high"), high: top("critical", "high"), medium: top("medium", "low"), low: top("medium", "low") };
  return (
    <Panel title="Risk trend, last 90 days">
      {points.length < 2 && <p className="mb-4 text-sm text-muted">The trend starts with the first assessment and gains one point a day.</p>}
      <div className="grid gap-x-8 gap-y-6 md:grid-cols-2">
        {levels.map((l) => <CountChart key={l} title={`${SEVERITY_LABEL[l]}, open`} kind="line" max={max[l]} points={points.map((p) => ({ day: p.day, value: p.severity[l] ?? 0 }))} />)}
      </div>
      {points.length > 0 && (
        <details className="mt-4 text-sm">
          <summary className="cursor-pointer font-medium text-petrol">Show the numbers as a table</summary>
          <div className="mt-2 max-h-72 overflow-auto rounded-md border border-line" tabIndex={0} role="region" aria-label="Risk trend">
            <table className="w-full text-left tabular-nums">
              <thead className="sticky top-0 bg-surface text-muted"><tr>{["Day", "Rules", ...levels.map((l) => SEVERITY_LABEL[l]), "Informational", "No hits in 90 days"].map((h) => <th key={h} scope="col" className="px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
              <tbody className="divide-y divide-line">{[...points].reverse().map((p) => <tr key={p.day}>{[p.day, p.rules, ...levels.map((l) => p.severity[l]), p.severity.info, p.unused_90_days].map((v, i) => <td key={i} className="px-3 py-1.5">{v}</td>)}</tr>)}</tbody>
            </table>
          </div>
        </details>
      )}
    </Panel>
  );
}
