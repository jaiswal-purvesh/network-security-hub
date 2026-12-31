"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import type { ReactNode } from "react";
import useSWR from "swr";

import { CommentForm, FindingActions } from "@/components/analysis/finding-actions";
import { Guard } from "@/components/guard";
import { SEVERITY_LABEL, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { Facts } from "@/components/ui/facts";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { Finding, FindingEvent } from "@/lib/api/client";
import { dateTime, day } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePages } from "@/lib/use-pages";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";

export default function FindingPage() {
  return <Guard permission="analysis:view"><FindingView /></Guard>;
}

function FindingView() {
  const { id } = useParams<{ id: string }>();
  const can = useCan();
  const { data: f, error, mutate } = useSWR<Finding>(`/findings/${id}`, { refreshInterval: 60_000 });
  const history = usePages<FindingEvent>(`/findings/${id}/history`, {});
  if (error && !f) return <ErrorState error={error} onRetry={() => mutate()} />;
  if (!f) return <p role="status" className="text-muted">Loading</p>;
  // The answer already holds the new version, so the next step can follow at once.
  const reload = (updated: Finding) => { void mutate(updated, { revalidate: false }); void history.mutate(); };
  return (
    <>
      <p className="mb-2 text-sm"><Link href="/rule-analysis/findings?status=active" className={LINK}>All findings</Link></p>
      <PageHeader title={f.title} description={`${f.code}. ${f.reason}`} action={<div className="flex flex-wrap gap-2">{f.data_origin !== "live" && <StatusBadge status={f.data_origin} />}<SeverityBadge severity={f.severity} /><StatusBadge status={f.status} /></div>} />
      <div className="space-y-5">
        {f.data_origin !== "live" && <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark"><strong className="font-semibold">Simulated data.</strong> The rule behind this finding does not exist on a real firewall.</p>}
        {f.status === "fixed" && <p className="rounded-md bg-ok-tint px-4 py-2.5 text-sm">The latest assessment no longer finds this problem. Validate the fix and close the finding.</p>}
        <FindingActions finding={f} onDone={reload} />
        <div className="grid items-start gap-5 xl:grid-cols-2">
          <Panel title="Evidence"><Facts rows={f.evidence.map((e) => [e.label, e.value])} /></Panel>
          <Panel title="Recommended remediation"><p className="text-sm">{f.remediation}</p><p className="mt-3 text-sm text-muted">The Hub reads the firewalls and does not change them. Make the change through your change process.</p></Panel>
        </div>
        <div className="grid items-start gap-5 xl:grid-cols-2">
          <Panel title="Rule">
            <Facts rows={[
              ["Rule", can("policy:view") ? <Link key="r" href={`/firewalls/rules/${f.rule_id}`} className={LINK}>{f.rule_name}</Link> : f.rule_name],
              ["Rule ID", <span key="i" className="font-mono text-[0.8125rem]">{f.rule_uuid ?? f.rule_id}</span>],
              ["Device group", f.device_group],
              ["Firewalls", f.firewalls.length ? <ul key="f">{f.firewalls.map((x) => <li key={x.id}><Link href={`/firewalls/${x.id}`} className={LINK}>{x.hostname}</Link></li>)}</ul> : "None"],
              ...(f.rule_removed ? [["Note", "The rule was removed from the system"] as [string, ReactNode]] : []),
            ]} />
          </Panel>
          <Panel title="Handling">
            <Facts rows={[
              ["Risk category", f.category], ["Severity", SEVERITY_LABEL[f.severity]],
              ["Assigned to", f.assignee?.display_name ?? "Nobody"],
              ["First detected", dateTime(f.first_detected_at)], ["Last detected", dateTime(f.last_detected_at)],
              ...(f.occurrences > 1 ? [["Came back", `${f.occurrences - 1} ${f.occurrences === 2 ? "time" : "times"} after it was fixed`] as [string, ReactNode]] : []),
              ...(f.ticket ? [["Ticket", f.ticket] as [string, ReactNode]] : []), ...(f.due_on ? [["Due", day(f.due_on)] as [string, ReactNode]] : []),
              ...(f.exception && ["accepted", "exception_requested"].includes(f.status) ? [
                ["Exception", f.exception.reason], ["Until", day(f.exception.until)], ["Asked by", f.exception.requested_by ?? "Unknown"], ["Approved by", f.exception.approved_by ?? "Not decided yet"],
              ] as [string, ReactNode][] : []),
            ]} />
          </Panel>
        </div>
        <Panel title="History" flush>
          <CommentForm finding={f} onDone={reload} />
          <DataTable caption="History of the finding" rows={history.rows} rowKey={(e) => e.id} error={history.error} onRetry={() => history.mutate()} pagination={history} empty={<EmptyState title="Nothing yet" />} columns={[
            { key: "at", header: "When", className: "whitespace-nowrap", cell: (e) => dateTime(e.at) },
            { key: "who", header: "Who", className: "whitespace-nowrap", cell: (e) => e.actor ?? "Assessment" },
            { key: "what", header: "What", cell: (e) => <><span className="font-medium">{describe(e)}</span>{e.comment && <span className="mt-0.5 block whitespace-pre-wrap">{e.comment}</span>}</> },
          ]} />
        </Panel>
      </div>
    </>
  );
}

const plain = (v: unknown) => String(v ?? "nobody").replaceAll("_", " ");
function describe(e: FindingEvent): string {
  const d = e.details as Record<string, string | null>;
  switch (e.kind) {
    case "detected": return `Detected. ${d.reason}`;
    case "returned": return `Detected again. ${d.reason}`;
    case "fixed": return `No longer detected. ${d.reason}`;
    case "changed": return `Now: ${d.after}`;
    case "severity": return `Severity changed from ${plain(d.before)} to ${plain(d.after)}`;
    case "assigned": return d.after ? `Assigned to ${d.after}` : `No longer assigned to ${plain(d.before)}`;
    case "comment": return "Comment";
    case "status": return `Status changed from ${plain(d.before)} to ${plain(d.after)}${d.ticket ? `, ticket ${d.ticket}` : ""}${d.due_on ? `, due ${day(d.due_on)}` : ""}`;
    case "exception_requested": return `Asked for an exception until ${day(d.until!)}`;
    case "exception_approved": return `Exception approved until ${day(d.until!)}`;
    case "exception_refused": return "Exception refused";
    case "exception_ended": return `Open again. ${d.reason}`;
    case "closed": return "Closed after validation";
    default: return plain(e.kind);
  }
}
