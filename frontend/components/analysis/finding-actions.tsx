"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { SelectField, TextAreaField, TextField } from "@/components/ui/form";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Finding, type Person } from "@/lib/api/client";
import { useCan } from "@/lib/session";

type Action = "assign" | "review" | "remediate" | "exception" | "approve" | "refuse" | "reopen" | "close";
const LABEL: Record<Action, string> = {
  assign: "Assign", review: "Mark as under review", remediate: "Request remediation", exception: "Ask for an exception",
  approve: "Approve exception", refuse: "Refuse exception", reopen: "End the exception", close: "Validate and close",
};
const WORKING = ["open", "under_review", "remediation_requested"];

/** Only the steps that are possible now. The server decides again. */
function possible(f: Finding, can: (p: string) => boolean): Action[] {
  const work = can("finding:manage"), working = WORKING.includes(f.status);
  return ([
    ["approve", f.status === "exception_requested" && can("exception:approve")], ["refuse", f.status === "exception_requested" && can("exception:approve")],
    ["close", work && f.status === "fixed"], ["assign", work && f.status !== "closed"], ["review", work && working && f.status !== "under_review"],
    ["remediate", work && working && f.status !== "remediation_requested"], ["exception", working && can("exception:create")],
    ["reopen", work && (f.status === "accepted" || f.status === "exception_requested")],
  ] as [Action, boolean][]).filter(([, ok]) => ok).map(([a]) => a);
}

export function FindingActions({ finding, onDone }: { finding: Finding; onDone: (updated: Finding) => void }) {
  const [open, setOpen] = useState<Action | null>(null);
  const actions = possible(finding, useCan());
  if (!actions.length) return null;
  return (
    <div className="flex flex-wrap gap-2">
      {actions.map((a, i) => <Button key={a} variant={i === 0 ? "primary" : "secondary"} onClick={() => setOpen(a)}>{LABEL[a]}</Button>)}
      {open && <ActionDialog action={open} finding={finding} onClose={() => setOpen(null)} onDone={onDone} />}
    </div>
  );
}

const iso = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);

function ActionDialog({ action, finding, onClose, onDone }: { action: Action; finding: Finding; onClose: () => void; onDone: (updated: Finding) => void }) {
  const toast = useToast();
  const { data: people } = useSWR<Person[]>(action === "assign" ? "/findings/assignees" : null);
  const [version] = useState(finding.revision);
  const [form, setForm] = useState({ comment: "", ticket: finding.ticket ?? "", date: "", person: finding.assignee?.id ?? "" });
  const [limits] = useState(() => ({ min: iso(1), max: iso(365) }));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });
  const comment = form.comment.trim();
  const request: Record<Action, [string, unknown, string]> = {
    assign: ["assign", { user_id: form.person || null }, "Assignment saved"],
    review: ["status", { status: "under_review", comment }, "Marked as under review"],
    remediate: ["status", { status: "remediation_requested", comment, ticket: form.ticket || null, due_on: form.date || null }, "Remediation requested"],
    exception: ["exception", { reason: comment, until: form.date }, "Exception requested"],
    approve: ["exception/decision", { approve: true, comment }, "Exception approved"],
    refuse: ["exception/decision", { approve: false, comment }, "Exception refused"],
    reopen: ["status", { status: "open", comment }, "The finding is open again"],
    close: ["close", { comment }, "Finding closed"],
  };
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const [path, body, done] = request[action];
    try { const updated = await api<Finding>(`/findings/${finding.id}/${path}`, { method: "POST", version, body }); toast(done); onDone(updated); onClose(); }
    catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  const text = (label: string, needed: boolean, hint?: string, min?: number) => <TextAreaField label={label} hint={hint} rows={4} required={needed} minLength={min} maxLength={4000} className="!font-sans" value={form.comment} onChange={set("comment")} />;
  return (
    <Dialog title={LABEL[action]} onClose={onClose}>
      <form onSubmit={send} className="space-y-4">
        <p className="text-sm text-muted">{finding.code}, {finding.title} on {finding.rule_name}</p>
        {action === "assign" && <SelectField label="Assigned to" value={form.person} onChange={set("person")}><option value="">Nobody</option>{people?.map((p) => <option key={p.id} value={p.id}>{p.display_name}</option>)}</SelectField>}
        {action === "review" && text("Comment (optional)", false)}
        {action === "remediate" && <>
          {text("What has to change on the firewall", true, "The Hub does not change the firewall. This describes the work for the person who does.")}
          <div className="grid gap-4 sm:grid-cols-2"><TextField label="Ticket (optional)" maxLength={100} placeholder="CHG0050001" value={form.ticket} onChange={set("ticket")} /><TextField label="Due date (optional)" type="date" value={form.date} onChange={set("date")} /></div></>}
        {action === "exception" && <>
          {text("Why the risk has to stay for now, and what limits it", true, undefined, 10)}
          <TextField label="Until" type="date" required min={limits.min} max={limits.max} value={form.date} onChange={set("date")} hint="At most one year. The finding opens again on its own after this date, or earlier if the rule changes." />
          <p className="text-sm">Someone with the role Change Approver has to agree.</p></>}
        {action === "approve" && <><p className="rounded-md bg-page p-3 text-sm">{finding.exception?.reason}<span className="mt-1 block text-muted">Asked by {finding.exception?.requested_by}, until {finding.exception?.until}</span></p>{text("Comment (optional)", false)}</>}
        {action === "refuse" && text("Why it is refused", true)}
        {action === "reopen" && text("Why the exception ends", true)}
        {action === "close" && text("How the fix was validated", true, "The assessment no longer finds the problem. Say how you confirmed it, for example on the firewall or in the traffic log.", 3)}
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>{action === "assign" ? "Save assignment" : LABEL[action]}</Button>
      </form>
    </Dialog>
  );
}

export function CommentForm({ finding, onDone }: { finding: Finding; onDone: (updated: Finding) => void }) {
  const toast = useToast();
  const may = useCan()("finding:manage");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  if (!may) return null;
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try { const updated = await api<Finding>(`/findings/${finding.id}/comments`, { method: "POST", body: { comment: text } }); setText(""); toast("Comment added"); onDone(updated); } catch (err) { setProblem(errorText(err)); }
    setBusy(false);
  };
  return (
    <form onSubmit={send} className="space-y-3 border-b border-line p-4">
      <TextAreaField label="Add a comment" rows={2} required maxLength={4000} className="!font-sans" value={text} onChange={(e) => setText(e.target.value)} />
      <InlineError>{problem}</InlineError>
      <Button type="submit" busy={busy} disabled={!text.trim()}>Add comment</Button>
    </form>
  );
}
