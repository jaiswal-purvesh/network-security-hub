"use client";

import { useState, type FormEvent } from "react";

import { Badge, type Tone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { TextAreaField, TextField } from "@/components/ui/form";
import { Panel } from "@/components/ui/panel";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Change, type ChangeStage } from "@/lib/api/client";
import { dateTime } from "@/lib/format";

const LOOK: Record<ChangeStage["status"], [Tone, string]> = { waiting: ["idle", "Not started"], pending: ["warn", "Waiting"], approved: ["ok", "Approved"], rejected: ["critical", "Rejected"], withdrawn: ["idle", "Withdrawn"] };
type Open = { stage: ChangeStage; what: "approve" | "reject" | "escalate" };

export function Stages({ change, onDone }: { change: Change; onDone: (c: Change) => void }) {
  const [open, setOpen] = useState<Open | null>(null);
  const current = change.stages.filter((s) => s.round === change.round);
  const earlier = change.stages.filter((s) => s.round < change.round && s.decided_by);
  return (
    <Panel title="Approvals" flush>
      {current.length === 0 ? <p className="px-4 py-6 text-sm text-muted">The approvals start when the request is submitted.</p> : (
        <ol className="divide-y divide-line">
          {current.map((s) => (
            <li key={s.id} className="px-4 py-3 text-sm">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium">{s.name}</span><Badge tone={LOOK[s.status][0]}>{LOOK[s.status][1]}</Badge>
                {s.escalated_at && s.status === "pending" && <Badge tone="critical">Escalated</Badge>}
                {s.timing === "after" && <Badge tone="info">Review afterwards</Badge>}
              </div>
              <p className="mt-0.5 text-muted">{s.decided_by ? `${s.decided_by}, ${dateTime(s.decided_at)}` : [s.approver && `Decides: ${s.approver}`, s.status === "pending" && s.due_at && `due ${dateTime(s.due_at)}`].filter(Boolean).join(", ")}</p>
              {s.comment && <p className="mt-1 whitespace-pre-wrap">{s.comment}</p>}
              {s.status === "pending" && (s.can_decide || change.can.includes("escalate")) && (
                <div className="mt-2 flex flex-wrap gap-2">
                  {s.can_decide && <><Button variant="primary" onClick={() => setOpen({ stage: s, what: "approve" })}>Approve</Button><Button variant="danger" onClick={() => setOpen({ stage: s, what: "reject" })}>Reject</Button></>}
                  {change.can.includes("escalate") && !s.escalated_at && <Button variant="quiet" onClick={() => setOpen({ stage: s, what: "escalate" })}>Escalate</Button>}
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
      {earlier.length > 0 && (
        <details className="border-t border-line px-4 py-3 text-sm">
          <summary className="cursor-pointer font-medium text-petrol">Decisions of earlier submissions</summary>
          <ul className="mt-2 space-y-1.5">{earlier.map((s) => <li key={s.id}>Submission {s.round}, {s.name}: {LOOK[s.status][1].toLowerCase()} by {s.decided_by}, {dateTime(s.decided_at)}{s.comment && <span className="block text-muted">{s.comment}</span>}</li>)}</ul>
        </details>
      )}
      {open && <StageDialog open={open} change={change} onClose={() => setOpen(null)} onDone={onDone} />}
    </Panel>
  );
}

function StageDialog({ open: { stage, what }, change, onClose, onDone }: { open: Open; change: Change; onClose: () => void; onDone: (c: Change) => void }) {
  const toast = useToast();
  const [version] = useState(change.revision);
  const [comment, setComment] = useState("");
  const [ticket, setTicket] = useState(change.ticket ?? "");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const last = stage.code === "change_management" && what === "approve";
  const label = { approve: "Approve", reject: "Reject", escalate: "Escalate" }[what];
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const base = `/changes/${change.id}/stages/${stage.id}`;
    try {
      const updated = what === "escalate" ? await api<Change>(`${base}/escalate`, { method: "POST", body: { reason: comment } })
        : await api<Change>(`${base}/decision`, { method: "POST", version, body: { approve: what === "approve", comment, ...(last ? { ticket } : {}) } });
      toast({ approve: "Approved", reject: "Rejected", escalate: "Escalated" }[what]); onDone(updated); onClose();
    } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  const warnings = change.validation.filter((c) => c.status === "warning");
  return (
    <Dialog title={`${label}: ${stage.name}`} onClose={onClose}>
      <form onSubmit={send} className="space-y-4">
        <p className="text-sm"><span className="font-medium">{change.code}</span>, {change.summary}, in {change.device_group}</p>
        {what === "approve" && warnings.length > 0 && <div className="rounded-md bg-warn-tint px-3 py-2 text-sm"><p className="font-medium">You accept these warnings:</p><ul className="mt-1 list-disc pl-5">{warnings.map((w) => <li key={w.title}>{w.title}: {w.detail}</li>)}</ul></div>}
        {last && <TextField label="ServiceNow change number" required value={ticket} pattern="[Cc][Hh][Gg][0-9]{4,12}" placeholder="CHG0040112" onChange={(e) => setTicket(e.target.value)} hint="The Hub has no connection to ServiceNow. Check there that the change is approved." />}
        <TextAreaField label={what === "approve" ? "Comment (optional)" : "Reason"} rows={3} className="!font-sans" required={what !== "approve"} minLength={what === "approve" ? undefined : 3} maxLength={2000} value={comment} onChange={(e) => setComment(e.target.value)} />
        <InlineError>{problem}</InlineError>
        <div className="flex gap-2"><Button type="submit" variant={what === "reject" ? "danger" : "primary"} busy={busy}>{label}</Button><Button onClick={onClose}>Cancel</Button></div>
      </form>
    </Dialog>
  );
}
