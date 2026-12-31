"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { TextAreaField } from "@/components/ui/form";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Change } from "@/lib/api/client";

type Action = "withdraw" | "cancel" | "rollback" | "prepare" | "push" | "recheck" | "submit";
const ASK: Record<Action, { button: string; title: string; text: string; reason?: number; danger?: boolean; done: string }> = {
  submit: { button: "Submit for approval", title: "Submit this request?", text: "It is checked again, and then the first approver is told.", done: "Submitted" },
  prepare: { button: "Prepare the deployment", title: "Prepare the deployment?", text: "The Hub reads Panorama now and shows the exact steps. Nothing is written. A second person then releases it.", done: "The preview is being made" },
  push: { button: "Push again", title: "Prepare a second push?", text: "Panorama already has the change. The Hub checks that, and after a release by a second person it pushes the device group again.", done: "The preview is being made" },
  recheck: { button: "Check the result again", title: "Check the result again?", text: "The Hub reads Panorama and the firewalls again. Nothing is written.", done: "Checking again" },
  rollback: { button: "Prepare a rollback", title: "Prepare a rollback?", text: "The Hub works out the steps that undo this one change, and nothing else. A second person then releases them. If somebody has edited the rule since, the Hub stops and says so.", reason: 10, danger: true, done: "The preview is being made" },
  withdraw: { button: "Withdraw", title: "Withdraw this request?", text: "It becomes a draft again. The approvals so far no longer count.", reason: 3, done: "Withdrawn" },
  cancel: { button: "Cancel request", title: "Cancel this request for good?", text: "It stays in the history and cannot be opened again.", reason: 3, danger: true, done: "Cancelled" },
};
const ORDER: Action[] = ["submit", "prepare", "push", "recheck", "rollback", "withdraw", "cancel"];

export function ChangeActions({ change, onDone }: { change: Change; onDone: (c: Change) => void }) {
  const [open, setOpen] = useState<Action | null>(null);
  const waiting = change.deployments.some((d) => d.status === "ready" || d.status === "preparing");
  const actions = ORDER.filter((a) => change.can.includes(a) && !(a === "prepare" && waiting));
  const edit = change.can.includes("edit");
  if (!actions.length && !edit) return null;
  return (
    <div className="flex flex-wrap gap-2">
      {actions.map((a, i) => <Button key={a} variant={i === 0 && !ASK[a].danger ? "primary" : ASK[a].danger ? "danger" : "secondary"} onClick={() => setOpen(a)}>{ASK[a].button}</Button>)}
      {edit && <Link href={`/changes/${change.id}/edit`} className="inline-flex min-h-9 items-center rounded-md border border-field bg-surface px-3 text-sm font-medium hover:border-petrol hover:text-petrol-dark">Edit</Link>}
      {open && <ActionDialog action={open} change={change} onClose={() => setOpen(null)} onDone={onDone} />}
    </div>
  );
}

function ActionDialog({ action, change, onClose, onDone }: { action: Action; change: Change; onClose: () => void; onDone: (c: Change) => void }) {
  const toast = useToast();
  const ask = ASK[action];
  const [version] = useState(change.revision);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const last = change.deployments.at(-1);
    const [path, body]: [string, unknown] = action === "submit" ? ["submit", { comment: "" }] : action === "recheck" ? [`deployments/${last?.id}/recheck`, undefined]
      : action === "withdraw" || action === "cancel" ? [action, { reason }] : ["deployments", { kind: action === "prepare" ? "deploy" : action, reason }];
    try { onDone(await api<Change>(`/changes/${change.id}/${path}`, { method: "POST", version, body })); toast(ask.done); onClose(); }
    catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <Dialog title={ask.title} onClose={onClose}>
      <form onSubmit={send} className="space-y-4">
        <p>{ask.text}</p>
        {ask.reason && <TextAreaField label="Reason" rows={3} className="!font-sans" required minLength={ask.reason} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />}
        <InlineError>{problem}</InlineError>
        <div className="flex gap-2"><Button type="submit" variant={ask.danger ? "danger" : "primary"} busy={busy}>{ask.button}</Button><Button onClick={onClose}>Close</Button></div>
      </form>
    </Dialog>
  );
}

export function CommentBox({ change, onDone }: { change: Change; onDone: (c: Change) => void }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  if (!change.can.includes("comment")) return null;
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try { onDone(await api<Change>(`/changes/${change.id}/comments`, { method: "POST", body: { comment: text } })); setText(""); }
    catch (err) { setProblem(errorText(err)); }
    setBusy(false);
  };
  return (
    <form onSubmit={send} className="space-y-3 border-b border-line p-4">
      <TextAreaField label="Add a comment" rows={2} className="!font-sans" maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} />
      <InlineError>{problem}</InlineError>
      <Button type="submit" busy={busy} disabled={!text.trim()}>Add comment</Button>
    </form>
  );
}
