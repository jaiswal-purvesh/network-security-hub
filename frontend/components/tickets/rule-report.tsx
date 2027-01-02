"use client";

import Link from "next/link";
import useSWR from "swr";

import { NetworkPathView } from "@/components/tickets/network-path";
import { Badge } from "@/components/ui/badge";
import { ErrorState } from "@/components/ui/states";
import type { RuleReport, Ticket } from "@/lib/api/client";
import { dateTime } from "@/lib/format";
import { PATH, splitChecks, VALIDATION } from "@/lib/validation";

type Check = RuleReport["checks"][number];

/** What the Hub checked about one rule, what it saw and what to do. */
export function RuleReportView({ ticket, number }: { ticket: Ticket; number: number }) {
  const { data: r, error, mutate } = useSWR<RuleReport | null>(`/tickets/${ticket.id}/rules/${number}/validation?v=${ticket.revision}-${ticket.validated_at ?? ""}`);
  if (error) return <ErrorState error={error} onRetry={() => mutate()} />;
  if (r === undefined) return <p role="status" className="text-sm text-muted">Loading the report</p>;
  if (r === null) return <p className="text-sm text-muted">There is no report for this rule yet.</p>;
  const { open, passed, other } = splitChecks(r.checks);
  return (
    <div className="space-y-5">
      <p className="flex flex-wrap items-center gap-2 text-sm"><Badge tone={VALIDATION[r.status][0]}>{VALIDATION[r.status][1]}</Badge><span>Network path</span><Badge tone={PATH[r.path_status][0]}>{PATH[r.path_status][1]}</Badge>
        <span className="text-muted">Checked {dateTime(r.confirmed_at)}, <Link href="/administration/network-standards" className="text-petrol underline-offset-4 hover:underline">{r.standards_version ? `standards version ${r.standards_version}` : "before any standard was set"}</Link></span></p>
      {r.limited && <p className="rounded-md bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark">A part of this path runs over firewalls outside your device groups. The report leaves their details out.</p>}
      {open.length > 0 && <section><h3 className="mb-2 font-semibold">To look at ({open.length})</h3><ul className="divide-y divide-line border-y border-line">{open.map((c) => <Open key={c.code} c={c} />)}</ul></section>}
      {r.paths.length > 0 && <section><h3 className="mb-2 font-semibold">Network path</h3><div className="space-y-3">{r.paths.map((p, i) => <NetworkPathView key={i} path={p} />)}</div></section>}
      {passed.length > 0 && <Rest title={`Passed (${passed.length})`} checks={passed} />}
      {other.length > 0 && <Rest title={`Not applicable (${other.length})`} checks={other} />}
      {r.earlier.length > 0 && <details className="text-sm"><summary className="cursor-pointer font-semibold">Earlier results ({r.earlier.length})</summary>
        <ul className="mt-2 space-y-1">{r.earlier.map((e) => <li key={e.at} className="flex flex-wrap items-center gap-2">{dateTime(e.at)}<Badge tone={VALIDATION[e.status][0]}>{VALIDATION[e.status][1]}</Badge><span className="text-muted">{e.standards_version ? `Standards version ${e.standards_version}` : "No standards"}</span></li>)}</ul></details>}
    </div>
  );
}

function Open({ c }: { c: Check }) {
  return (
    <li className="py-3 text-sm">
      <p className="flex flex-wrap items-center gap-2"><Badge tone={VALIDATION[c.status][0]}>{VALIDATION[c.status][1]}</Badge><span className="font-medium">{c.title}</span><span className="text-muted">{c.category}{c.mandatory && ", mandatory"}</span></p>
      <p className="mt-1 break-words">{c.observed}</p>
      <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5">
        {([["Expected", c.expected], ["Risk", c.risk], ["What to do", c.remediation]] as const).filter(([, v]) => v).map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}
      </dl>
    </li>
  );
}

function Rest({ title, checks }: { title: string; checks: Check[] }) {
  return (
    <details className="text-sm"><summary className="cursor-pointer font-semibold">{title}</summary>
      <ul className="mt-2 divide-y divide-line border-y border-line">{checks.map((c) => <li key={c.code} className="py-2"><span className="font-medium">{c.title}</span><span className="block break-words text-muted">{c.observed}</span></li>)}</ul></details>
  );
}
