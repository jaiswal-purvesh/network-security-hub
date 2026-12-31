"use client";

import { useState } from "react";

import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";
import { api, ApiError, errorText, type Job } from "@/lib/api/client";
import { useCan } from "@/lib/session";

export function AssessButton() {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  if (!useCan()("finding:manage")) return null;
  const start = async () => {
    setBusy(true);
    try { await api<Job>("/assessment/run", { method: "POST" }); toast("Assessment started. The numbers update when it is done."); }
    catch (e) { toast(e instanceof ApiError && e.code === "job_active" ? "An assessment is already running" : errorText(e)); }
    setBusy(false);
  };
  return <Button busy={busy} onClick={start}>Assess now</Button>;
}
