"use client";

import { useEffect } from "react";

import { CONFIRM_CHANNEL, type ConfirmMessage } from "@/lib/confirm";

export function Confirmed({ problem }: { problem: string | null }) {
  useEffect(() => {
    // Not window.opener: the sign-in pages of Microsoft may cut that link.
    const channel = new BroadcastChannel(CONFIRM_CHANNEL);
    channel.postMessage({ error: problem } satisfies ConfirmMessage);
    channel.close();
    window.close();
  }, [problem]);
  return (
    <main className="mx-auto max-w-md p-8">
      <h1 className="text-xl font-semibold">{problem ? "Identity not confirmed" : "Identity confirmed"}</h1>
      <p role="status" className="mt-2 text-muted">{problem ?? "Close this window and go back to the page you were on."}</p>
    </main>
  );
}
