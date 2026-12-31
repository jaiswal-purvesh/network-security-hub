"use client";

import { useState, type FormEvent } from "react";

import { CheckList } from "@/components/changes/check-list";
import { Badge, type Tone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Facts } from "@/components/ui/facts";
import { TextAreaField } from "@/components/ui/form";
import { Panel } from "@/components/ui/panel";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Change, type ChangeDeployment } from "@/lib/api/client";
import { FIELD, show } from "@/lib/changes";
import { dateTime } from "@/lib/format";
import { useCan } from "@/lib/session";

const TITLE = { deploy: "Deployment", push: "Second push", rollback: "Rollback" } as const;
const LOOK: Record<ChangeDeployment["status"], [Tone, string]> = {
  preparing: ["info", "Preparing the preview"], blocked: ["critical", "Stopped by a check"], ready: ["warn", "Waits for a second person"], released: ["info", "Released"],
  running: ["info", "Running"], succeeded: ["ok", "Done and verified"], incomplete: ["high", "Needs attention"], failed: ["critical", "Failed"], discarded: ["idle", "Discarded"],
};
const STEP: Record<string, [Tone, string]> = { ok: ["ok", "Done"], warning: ["warn", "Warning"], failed: ["critical", "Failed"], info: ["info", "Note"] };
const CODE = "overflow-x-auto rounded-md border border-line bg-page p-3 font-mono text-[0.8125rem] whitespace-pre";

/** One attempt: the preview, the checks, the log and the proof. */
export function Deployment({ change, d, latest, onDone }: { change: Change; d: ChangeDeployment; latest: boolean; onDone: (c: Change) => void }) {
  const [open, setOpen] = useState<"release" | "discard" | null>(null);
  const may = useCan();
  const waiting = d.status === "ready";
  const [tone, label] = LOOK[d.status];
  const done = d.steps.length > 0;
  const download = d.has_snapshot && may("backup:download");
  return (
    <Panel title={`${TITLE[d.kind]}, attempt ${d.number}`} action={<Badge tone={tone}>{label}</Badge>}>
      <div className="space-y-5">
        {d.reason && <p className={`rounded-md px-4 py-2.5 text-sm ${d.status === "discarded" ? "bg-idle-tint" : "bg-critical-tint text-critical"}`}>{d.reason}</p>}
        {waiting && (
          <div className="rounded-md bg-warn-tint px-4 py-3 text-sm">
            <p>{d.can_release ? "Compare the preview with the request. Nothing has been written yet. Your release starts the commit and the push." : "A second person has to release this: not the requester, and not who prepared it. Nothing has been written yet."}</p>
            {d.can_release && <div className="mt-3 flex flex-wrap gap-2"><Button variant="primary" onClick={() => setOpen("release")}>{d.kind === "rollback" ? "Release the rollback" : "Release to the firewalls"}</Button><Button onClick={() => setOpen("discard")}>Discard the preview</Button></div>}
          </div>
        )}
        <Facts rows={[
          ["What", d.summary ?? "Not known yet"], ["Prepared by", `${d.prepared_by}, ${dateTime(d.prepared_at)}`],
          ...(d.released_by ? [["Released by", `${d.released_by}, ${dateTime(d.released_at)}`] as [string, string]] : []),
          ...(d.finished_at ? [["Finished", dateTime(d.finished_at)] as [string, string]] : []),
          ...(d.verified_at ? [["Verified", dateTime(d.verified_at)] as [string, string]] : []),
          ...(d.plan_hash ? [["Preview ID", <span key="h" className="font-mono text-[0.8125rem]">{d.plan_hash.slice(0, 16)}</span>] as [string, React.ReactNode]] : []),
        ]} />
        {(d.before || d.planned) && <RuleComparison d={d} />}
        {d.firewalls.length > 0 && (
          <Section title="Firewalls">
            <ul className="divide-y divide-line rounded-md border border-line text-sm">
              {d.firewalls.map((f) => <li key={f.serial} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2"><span className="font-medium">{f.hostname}</span>{f.ok === null || f.ok === undefined ? <Badge tone={f.connected ? "ok" : "critical"}>{f.connected ? "Connected" : "Not connected"}</Badge> : <Badge tone={f.ok ? "ok" : "high"}>{f.ok ? "Verified" : "Not proven"}</Badge>}{f.detail && <span className="text-muted">{f.detail}</span>}</li>)}
            </ul>
          </Section>
        )}
        {(d.ours.length > 0 || d.others.length > 0) && (
          <Section title="Configuration before and after">
            <p className="text-sm">Changed by this request: {d.ours.map(said).join("; ") || "nothing"}.</p>
            <p className={`mt-1 text-sm ${d.others.length ? "text-high" : "text-muted"}`}>{d.others.length ? `Other differences: ${d.others.map(said).join("; ")}.` : "Nothing else changed in any device group."}</p>
          </Section>
        )}
        {d.checks.length > 0 && <details open={(waiting || d.status === "blocked") && latest}><summary className="cursor-pointer text-sm font-medium text-petrol">Checks of the preview</summary><div className="mt-2 rounded-md border border-line"><CheckList checks={d.checks} /></div></details>}
        {d.operations.length > 0 && (
          <details open={waiting && latest}>
            <summary className="cursor-pointer text-sm font-medium text-petrol">Exact steps on Panorama</summary>
            <ol className="mt-2 space-y-3 text-sm">{d.operations.map((o, i) => <li key={i}><p><span className="mr-2 text-muted tabular-nums">{i + 1}.</span>{o.text}</p><p className="mt-1 font-mono text-[0.8125rem] break-all text-muted">{o.action} {o.place}</p>{o.element && <pre tabIndex={0} className={`mt-1 ${CODE}`}>{o.element}</pre>}</li>)}</ol>
          </details>
        )}
        {(d.original || d.proposed) && (
          <details>
            <summary className="cursor-pointer text-sm font-medium text-petrol">Rule as configuration text</summary>
            <div className="mt-2 grid gap-3 lg:grid-cols-2">{([["Original", d.original], ["Proposed", d.proposed]] as const).map(([t, x]) => <div key={t} className="min-w-0"><p className="mb-1 text-sm font-medium">{t}</p><pre tabIndex={0} aria-label={`${t} configuration`} className={CODE}>{x ?? "The rule does not exist"}</pre></div>)}</div>
          </details>
        )}
        {done && (
          <details open={latest}>
            <summary className="cursor-pointer text-sm font-medium text-petrol">Deployment log</summary>
            <ol className="mt-2 divide-y divide-line rounded-md border border-line text-sm">{d.steps.map((s) => <li key={s.number} className="grid grid-cols-[4.75rem_5rem_1fr] gap-3 px-3 py-2"><time className="text-muted tabular-nums">{new Date(s.at).toLocaleTimeString()}</time><span><Badge tone={STEP[s.status]![0]}>{STEP[s.status]![1]}</Badge></span><span className="min-w-0 break-words"><span className="font-medium">{s.title}</span>{s.detail && <span className="block text-muted">{s.detail}</span>}</span></li>)}</ol>
          </details>
        )}
        {download && <p className="text-sm"><a className="font-medium text-petrol underline-offset-4 hover:underline" href={`/api/v1/changes/${change.id}/deployments/${d.id}/snapshot`}>Download the snapshot from before the change</a><span className="block text-muted">For comparison. The rollback undoes only this change and never loads a whole configuration.</span></p>}
      </div>
      {open && <ReleaseDialog what={open} change={change} d={d} onClose={() => setOpen(null)} onDone={onDone} />}
    </Panel>
  );
}

const said = (x: ChangeDeployment["ours"][number]) => `${x.name} ${x.what}${x.fields.length ? ` (${x.fields.map((f) => FIELD[f] ?? f).join(", ").toLowerCase()})` : ""}`;

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <section><h3 className="mb-2 text-sm font-semibold">{title}</h3>{children}</section>;
}

function RuleComparison({ d }: { d: ChangeDeployment }) {
  const before = d.before as Record<string, unknown> | null, planned = d.planned as Record<string, unknown> | null, actual = d.actual as Record<string, unknown> | null;
  const proven = d.steps.length > 0;
  const names = Object.keys(FIELD).filter((k) => {
    const same = JSON.stringify(before?.[k]) === JSON.stringify(planned?.[k]);
    return before && planned ? !same || k === "name" : show((planned ?? before)![k]) !== "None" && show((planned ?? before)![k]) !== "No";
  });
  const cell = (rule: Record<string, unknown> | null, k: string) => (rule ? show(rule[k]) : "");
  return (
    <Section title={planned ? "Rule" : "Rule to be removed"}>
      <div className="overflow-x-auto rounded-md border border-line" tabIndex={0} role="region" aria-label="Rule before and after">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-line text-muted"><tr><th scope="col" className="px-3 py-2 font-medium">Setting</th>{before && <th scope="col" className="px-3 py-2 font-medium">Original</th>}{planned && <th scope="col" className="px-3 py-2 font-medium">Proposed</th>}{proven && planned && <th scope="col" className="px-3 py-2 font-medium">Actual</th>}</tr></thead>
          <tbody className="divide-y divide-line">
            {names.map((k) => {
              const off = proven && planned && JSON.stringify(actual?.[k]) !== JSON.stringify(planned[k]);
              return <tr key={k} className="align-top"><th scope="row" className="px-3 py-1.5 font-normal text-muted">{FIELD[k]}</th>{before && <td className="px-3 py-1.5 break-words">{cell(before, k)}</td>}{planned && <td className="px-3 py-1.5 break-words">{cell(planned, k)}</td>}{proven && planned && <td className={`px-3 py-1.5 break-words ${off ? "font-medium text-critical" : ""}`}>{actual ? cell(actual, k) : "Not found"}</td>}</tr>;
            })}
          </tbody>
        </table>
      </div>
      {planned && <p className="mt-2 text-sm text-muted">Place: after {d.follows ?? "the top"} and before {d.precedes ?? "the end"} of the group.</p>}
    </Section>
  );
}

function ReleaseDialog({ what, change, d, onClose, onDone }: { what: "release" | "discard"; change: Change; d: ChangeDeployment; onClose: () => void; onDone: (c: Change) => void }) {
  const toast = useToast();
  const [version] = useState(change.revision);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const release = what === "release";
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try {
      const updated = await api<Change>(`/changes/${change.id}/deployments/${d.id}/${what}`, { method: "POST", version, body: release ? { plan_hash: d.plan_hash } : { reason } });
      toast(release ? "Released. The executor is working on it." : "Preview discarded"); onDone(updated); onClose();
    } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <Dialog title={release ? "Release this to the firewalls?" : "Discard the preview?"} onClose={onClose}>
      <form onSubmit={send} className="space-y-4 text-sm">
        {release ? (
          <>
            <p className="font-medium">{d.summary}</p>
            <p>The Hub locks Panorama, writes exactly these {d.operations.length} steps, commits them and pushes {change.device_group} to {d.firewalls.length} firewalls. It then reads the result back.</p>
            <p className="text-muted">A push also delivers other changes that are committed on Panorama and not yet pushed to this group.</p>
          </>
        ) : <TextAreaField label="Reason" rows={3} className="!font-sans" required minLength={3} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />}
        <InlineError>{problem}</InlineError>
        <div className="flex gap-2"><Button type="submit" variant={release ? "primary" : "danger"} busy={busy}>{release ? "Release" : "Discard the preview"}</Button><Button onClick={onClose}>Cancel</Button></div>
      </form>
    </Dialog>
  );
}
