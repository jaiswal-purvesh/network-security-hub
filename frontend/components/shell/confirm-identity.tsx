"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { TextField } from "@/components/ui/form";
import { InlineError } from "@/components/ui/states";
import { api, errorText } from "@/lib/api/client";
import { CONFIRM_CHANNEL, onConfirmationNeeded, type ConfirmMessage } from "@/lib/confirm";
import { useSession } from "@/lib/session";

/** Asks for the identity check when an action needs it. The page underneath keeps everything typed so far. */
export function ConfirmIdentity() {
  const { sign_in_method } = useSession();
  const answer = useRef<((ok: boolean) => void) | null>(null);
  const [open, setOpen] = useState(false);
  useEffect(() => onConfirmationNeeded(() => new Promise((resolve) => { answer.current = resolve; setOpen(true); })), []);
  if (!open) return null;
  const finish = (ok: boolean) => { setOpen(false); answer.current?.(ok); answer.current = null; };
  return (
    <Dialog title="Confirm who you are" onClose={() => finish(false)}>
      {sign_in_method === "emergency" ? <WithCode onDone={finish} /> : <WithEntra onDone={finish} />}
    </Dialog>
  );
}

function Why() {
  const { fresh_mfa_minutes } = useSession();
  return <p>This action needs a new identity check. It then counts for {fresh_mfa_minutes} minutes. What you entered stays on the page.</p>;
}

function WithEntra({ onDone }: { onDone: (ok: boolean) => void }) {
  const [waiting, setWaiting] = useState(false);
  const [problem, setProblem] = useState("");
  useEffect(() => {
    const channel = new BroadcastChannel(CONFIRM_CHANNEL);
    channel.onmessage = (e: MessageEvent<ConfirmMessage>) => {
      if (e.data.error) { setProblem(e.data.error); setWaiting(false); } else onDone(true);
    };
    return () => channel.close();
  }, [onDone]);
  const start = () => {
    setProblem("");
    const w = window.open("/api/v1/auth/step-up", "nsh-confirm", "popup,width=520,height=680");
    if (w) setWaiting(true); else setProblem("The browser blocked the sign-in window. Allow pop-ups for this site and try again.");
  };
  return (
    <div className="space-y-4">
      <Why />
      <InlineError>{problem}</InlineError>
      {waiting && <p role="status" className="text-sm text-muted">Finish the check in the window that opened.</p>}
      <div className="flex gap-2">
        <Button variant="primary" onClick={start}>{waiting ? "Open the window again" : "Confirm with multi-factor sign-in"}</Button>
        <Button onClick={() => onDone(false)}>Cancel</Button>
      </div>
    </div>
  );
}

function WithCode({ onDone }: { onDone: (ok: boolean) => void }) {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const form = new FormData(e.currentTarget);
    try {
      await api("/auth/emergency/confirm", { method: "POST", body: { password: form.get("password"), code: form.get("code") } });
      onDone(true);
    } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Why />
      <TextField label="Password" name="password" type="password" autoComplete="off" required maxLength={200} />
      <TextField label="Code from the authenticator app" name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required hint="Each code works once. If you just used one, wait for the next." />
      <InlineError>{problem}</InlineError>
      <div className="flex gap-2"><Button variant="primary" type="submit" busy={busy}>Confirm</Button><Button onClick={() => onDone(false)}>Cancel</Button></div>
    </form>
  );
}
