"use client";

import { useState } from "react";
import useSWR from "swr";

import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";
import { api, ApiError, errorText, type Integration, type Job } from "@/lib/api/client";
import { useCan } from "@/lib/session";

/** Starts every connected Palo Alto system at once. A system that is already being read is left alone. */
export function SyncButton({ label, only, onStarted }: { label: string; only?: "panorama"; onStarted?: () => void }) {
  const can = useCan();
  const toast = useToast();
  const allowed = can("integration:sync") && can("integration:view");
  const { data } = useSWR<Integration[]>(allowed ? "/integrations" : null);
  const [busy, setBusy] = useState(false);
  if (!allowed) return null;
  const systems = (data ?? []).filter((i) => i.type !== "servicenow" && i.connector_available && i.status !== "disabled" && (i.data_origin === "simulated" || i.credentials.length > 0) && (!only || i.type === only));
  const start = async () => {
    setBusy(true);
    let started = 0, problem = "";
    for (const s of systems) {
      try { await api<Job>(`/integrations/${s.id}/sync`, { method: "POST" }); started += 1; }
      catch (e) { if (!(e instanceof ApiError && e.code === "job_active")) problem = errorText(e); }
    }
    toast(problem || (started ? `Reading ${started} ${started === 1 ? "system" : "systems"}. New data appears in about a minute.` : systems.length ? "A synchronisation is already running" : "No system is ready. Register one under Integrations."));
    onStarted?.(); setBusy(false);
  };
  return <Button busy={busy} disabled={!data} onClick={start}>{label}</Button>;
}
