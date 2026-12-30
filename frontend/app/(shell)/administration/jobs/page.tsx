"use client";

import { useState } from "react";

import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { SelectField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Job } from "@/lib/api/client";
import { dateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePages } from "@/lib/use-pages";

export default function JobsPage() {
  return <Guard permission="job:view"><Jobs /></Guard>;
}

const result = (j: Job) => j.error ?? Object.entries(j.result).filter(([k]) => k !== "head_hash").map(([k, v]) => `${k.replaceAll("_", " ")}: ${v}`).join(", ");

function Jobs() {
  const toast = useToast();
  const mayRun = useCan()("job:run");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState("");
  const [problem, setProblem] = useState("");
  const jobs = usePages<Job>("/jobs", { status }, { refreshInterval: 5000 });
  const start = async (job_type: string) => {
    setBusy(job_type); setProblem("");
    try { await api("/jobs", { method: "POST", body: { job_type } }); toast("Job started"); } catch (e) { setProblem(errorText(e)); }
    await jobs.mutate(); setBusy("");
  };
  return (
    <>
      <PageHeader title="Background jobs" description="Work done by the background worker. Both maintenance jobs also run every night. Each integration is synchronised at its own interval."
        action={mayRun && <div className="flex flex-wrap gap-2">
          <Button busy={busy === "platform.audit_verify"} onClick={() => start("platform.audit_verify")}>Check the audit log</Button>
          <Button busy={busy === "platform.cleanup"} onClick={() => start("platform.cleanup")}>Clean up old records</Button>
        </div>} />
      <div className="space-y-4">
        <InlineError>{problem}</InlineError>
        <Panel flush>
          <div className="border-b border-line p-4 sm:max-w-xs">
            <SelectField label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">Any status</option><option value="queued">Waiting</option><option value="running">Running</option><option value="succeeded">Succeeded</option><option value="failed">Failed</option>
            </SelectField>
          </div>
          <DataTable caption="Background jobs" rows={jobs.rows} rowKey={(j) => j.id} error={jobs.error} onRetry={() => jobs.mutate()} pagination={jobs}
            empty={<EmptyState title="No jobs to show" />} columns={[
              { key: "job", header: "Job", cell: (j) => (j.integration_name ? `${j.label}: ${j.integration_name}` : j.label) },
              { key: "status", header: "Status", cell: (j) => <StatusBadge status={j.status} /> },
              { key: "trigger", header: "Started by", cell: (j) => (j.trigger === "manual" ? "A user" : j.trigger === "retry" ? `Attempt ${j.attempt}` : "Schedule") },
              { key: "created", header: "Requested", className: "whitespace-nowrap", cell: (j) => dateTime(j.created_at) },
              { key: "result", header: "Result", cell: result },
            ]} />
        </Panel>
      </div>
    </>
  );
}
