"use client";

import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { TextField } from "@/components/ui/form";
import { InlineError } from "@/components/ui/states";
import { api, errorText } from "@/lib/api/client";

export function EmergencySignIn({ returnTo }: { returnTo: string }) {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const form = new FormData(e.currentTarget);
    try {
      await api("/auth/emergency", { method: "POST", body: { username: form.get("username"), password: form.get("password"), code: form.get("code") } });
      // Only a path on this site: an address such as //example.com would leave it.
      const url = new URL(returnTo, window.location.origin);
      window.location.assign(url.origin === window.location.origin ? url.pathname + url.search : "/");
    } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <details className="border-t border-line pt-4">
      <summary className="cursor-pointer text-sm font-medium text-petrol">Entra ID is down: emergency sign-in</summary>
      <form onSubmit={submit} className="mt-4 space-y-4">
        <p className="rounded-md bg-warn-tint px-3 py-2 text-sm">Only for named emergency accounts. Every use is recorded and announced to all administrators.</p>
        <TextField label="Emergency user name" name="username" autoComplete="off" autoCapitalize="none" required maxLength={50} />
        <TextField label="Password" name="password" type="password" autoComplete="off" required maxLength={200} />
        <TextField label="Code from the authenticator app" name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required />
        <InlineError>{problem}</InlineError>
        <Button type="submit" busy={busy} className="w-full">Sign in for an emergency</Button>
      </form>
    </details>
  );
}
