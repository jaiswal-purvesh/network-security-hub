"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import type { ReactNode } from "react";
import useSWR from "swr";

import { ChangeActions, CommentBox } from "@/components/changes/change-actions";
import { CheckList } from "@/components/changes/check-list";
import { Deployment } from "@/components/changes/deployment";
import { Stages } from "@/components/changes/stages";
import { Guard } from "@/components/guard";
import { Badge, ChangeBadge, StatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { Facts } from "@/components/ui/facts";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { Change, ChangeEvent } from "@/lib/api/client";
import { CHANGE_TYPES, isMoving, PRIORITIES, show } from "@/lib/changes";
import { dateTime, day, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePages } from "@/lib/use-pages";

const LINK = "font-medium text-petrol underline-offset-4 hover:underline";

export default function ChangePage() {
  return <Guard permission="change:view"><ChangeView /></Guard>;
}

function ChangeView() {
  const { id } = useParams<{ id: string }>();
  const can = useCan();
  const { data: c, error, mutate } = useSWR<Change>(`/changes/${id}`, { refreshInterval: (latest?: Change) => (isMoving(latest) ? 2_000 : 30_000) });
  const history = usePages<ChangeEvent>(`/changes/${id}/history`, {}, { refreshInterval: isMoving(c) ? 3_000 : 60_000 });
  if (error && !c) return <ErrorState error={error} onRetry={() => mutate()} />;
  if (!c) return <p role="status" className="text-muted">Loading</p>;
  const reload = (updated: Change) => { void mutate(updated, { revalidate: false }); void history.mutate(); };
  const attempts = [...c.deployments].reverse();
  const shown = attempts.filter((d) => d.status !== "discarded"), discarded = attempts.filter((d) => d.status === "discarded");
  const traffic = c.change_type === "add" || c.change_type === "modify";
  const ruleLink = (id_: string, name: string) => (can("policy:view") ? <Link href={`/firewalls/rules/${id_}`} className={LINK}>{name}</Link> : name);
  const made = c.deployments.findLast((d) => d.planned)?.planned as Record<string, unknown> | undefined;
  return (
    <>
      <p className="mb-2 text-sm"><Link href="/changes" className={LINK}>All change requests</Link></p>
      <PageHeader title={`${c.code}: ${c.application}`} description={`${CHANGE_TYPES[c.change_type]} in ${c.device_group}. ${c.summary}`}
        action={<div className="flex flex-wrap gap-2">{c.data_origin !== "live" && <StatusBadge status={c.data_origin} />}{c.emergency && <Badge tone="critical">Emergency</Badge>}<ChangeBadge status={c.status} /></div>} />
      <div className="space-y-5">
        {c.data_origin !== "live" && <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark"><strong className="font-semibold">Simulated data.</strong> This request changes the simulated Panorama, not a real one.</p>}
        <ChangeActions change={c} onDone={reload} />
        <div className="grid items-start gap-5 xl:grid-cols-[3fr_2fr]">
          <div className="min-w-0 space-y-5">
            {shown.map((d) => <Deployment key={d.id} change={c} d={d} latest={d === attempts[0]} onDone={reload} />)}
            <Panel title="Request">
              <Facts rows={[
                ...(traffic ? [["Source", show(c.sources)], ["Destination", show(c.destinations)], ["Protocol and port", `${(c.protocol ?? "").toUpperCase()} ${c.ports}`], ["Application (App-ID)", c.applications.length ? show(c.applications) : "Any"], ["Source zone", show(c.source_zones)], ["Destination zone", show(c.destination_zones)]] as [string, ReactNode][] : []),
                ...(c.rule_id ? [["Rule", ruleLink(c.rule_id, c.rule_name ?? "Unknown")] as [string, ReactNode]] : []),
                ...(c.made_rule_id && c.change_type === "add" ? [["Rule on the firewalls", ruleLink(c.made_rule_id, String(made?.name ?? "Open the rule"))] as [string, ReactNode]] : []),
                ["Device group", c.device_group], ...(c.targets.length ? [["Only on", c.targets.join(", ")] as [string, ReactNode]] : []),
                ["Business justification", <span key="j" className="whitespace-pre-wrap">{c.business_justification}</span>],
                ["Implementation plan", <span key="i" className="whitespace-pre-wrap">{c.implementation_plan}</span>], ["Rollback plan", <span key="r" className="whitespace-pre-wrap">{c.rollback_plan}</span>],
              ]} />
            </Panel>
            <Panel title="History" flush>
              <CommentBox change={c} onDone={reload} />
              <DataTable caption="History of the request" rows={history.rows} rowKey={(e) => e.id} error={history.error} onRetry={() => history.mutate()} pagination={history} empty={<EmptyState title="Nothing yet" />} columns={[
                { key: "at", header: "When", className: "whitespace-nowrap", cell: (e) => dateTime(e.at) },
                { key: "who", header: "Who", className: "whitespace-nowrap", cell: (e) => e.actor ?? "The Hub" },
                { key: "what", header: "What", cell: (e) => <><span className="font-medium">{describe(e)}</span>{e.comment && <span className="mt-0.5 block whitespace-pre-wrap">{e.comment}</span>}</> },
                { key: "audit", header: "Audit entry", className: "whitespace-nowrap", cell: (e) => (e.audit_seq ? <span className="tabular-nums">{e.audit_seq}</span> : "") },
              ]} />
            </Panel>
          </div>
          <div className="min-w-0 space-y-5">
            <Stages change={c} onDone={reload} />
            <Panel title="Details">
              <Facts rows={[
                ["Requester", c.requester], ["Application owner", c.application_owner.display_name], ["Environment", ENVIRONMENTS[c.environment]], ["Business priority", PRIORITIES[c.priority]],
                ["Implementation date", dateTime(c.implementation_at)], ...(traffic ? [["Expiry date", c.expires_on ? day(c.expires_on) : "None"] as [string, ReactNode]] : []),
                ["ServiceNow", c.ticket ?? "Not given yet"], ["Created", dateTime(c.created_at)], ["Submitted", c.submitted_at ? dateTime(c.submitted_at) : "Not yet"], ...(c.round > 1 ? [["Submissions", c.round] as [string, ReactNode]] : []),
              ]} />
            </Panel>
            {c.validation.length > 0 && <Panel title="Validation at submission" flush><CheckList checks={c.validation} /></Panel>}
            {discarded.length > 0 && <Panel title="Discarded previews"><ul className="space-y-1.5 text-sm">{discarded.map((d) => <li key={d.id}>Attempt {d.number}, prepared by {d.prepared_by}, {dateTime(d.prepared_at)}. <span className="text-muted">{d.reason}</span></li>)}</ul></Panel>}
          </div>
        </div>
      </div>
    </>
  );
}

const ACTION: Record<string, string> = { deploy: "deployment", push: "second push", rollback: "rollback" };
function describe(e: ChangeEvent): string {
  const d = e.details as Record<string, string | boolean | null>;
  const what = ACTION[String(d.action)] ?? "deployment";
  const simple: Record<string, string> = {
    created: "Created as a draft", edited: "Edited", submitted: "Submitted", resubmitted: "Submitted again", approved: `${d.stage}: approved`, rejected: `${d.stage}: rejected`,
    approved_all: "All approvals are given", nobody_can_decide: `Nobody can decide on ${d.stage}`, comment: "Comment", withdrawn: "Withdrawn", cancelled: "Cancelled",
    escalated: d.overdue ? `${d.stage} is overdue and was escalated` : `${d.stage} was escalated`, prepared: `Asked for a preview of the ${what}`, preview_ready: `The preview of the ${what} is ready`,
    preview_blocked: `The preview of the ${what} was stopped`, released: `Released the ${what}`, discarded: "Discarded the preview", recheck: "Asked to check the result again",
    deploy_succeeded: "Deployed and verified", deploy_incomplete: "Deployment needs attention", deploy_failed: "Deployment failed", push_succeeded: "Pushed and verified", push_incomplete: "Second push needs attention",
    push_failed: "Second push failed", rollback_succeeded: "Rolled back and verified", rollback_incomplete: "Rollback needs attention", rollback_failed: "Rollback failed",
  };
  return simple[e.kind] ?? e.kind.replaceAll("_", " ");
}
