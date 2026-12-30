"use client";

import { useState } from "react";

import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, InlineError } from "@/components/ui/states";
import { api, errorText, type AuditEvent, type ChainResult } from "@/lib/api/client";
import { actionLabel, dateTime } from "@/lib/format";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

const AREAS = [["auth.", "Sign-in"], ["access.", "Refused access"], ["user.", "Users"], ["integration.", "Integrations"], ["job.", "Jobs"], ["setting.", "Settings"], ["audit.", "Audit"]];

export default function AuditPage() {
  return <Guard permission="audit:view"><Audit /></Guard>;
}

function Audit() {
  const [text, setText] = useState("");
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [open, setOpen] = useState<AuditEvent | null>(null);
  const [checking, setChecking] = useState(false);
  const [chain, setChain] = useState<ChainResult | null>(null);
  const [problem, setProblem] = useState("");
  const events = usePages<AuditEvent>("/audit-events", { q: useDebounced(text.trim()), action, outcome });

  const verify = async () => {
    setChecking(true); setProblem("");
    try { setChain(await api<ChainResult>("/audit-events/verify", { method: "POST" })); void events.mutate(); }
    catch (e) { setProblem(errorText(e)); } finally { setChecking(false); }
  };

  return (
    <>
      <PageHeader title="Audit log" description="Entries can be added but never changed. Each one is linked to the entry before it, so a missing or altered entry can be found."
        action={<Button onClick={verify} busy={checking}>{checking ? "Checking" : "Check the log"}</Button>} />
      <InlineError>{problem}</InlineError>
      {chain && (
        <p role="status" className={`mb-4 rounded-md px-4 py-3 text-sm ${chain.valid ? "bg-ok-tint text-ok" : "bg-critical-tint text-critical"}`}>
          {chain.valid ? `The log is intact. ${chain.checked.toLocaleString()} entries checked.` : `The log has been altered. ${chain.reason}.`}
        </p>
      )}
      <Panel flush>
        <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-[2fr_1fr_1fr]">
          <TextField label="User, action or resource id" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
          <SelectField label="Area" value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="">All areas</option>{AREAS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </SelectField>
          <SelectField label="Outcome" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            <option value="">Any outcome</option><option value="success">Success</option><option value="denied">Denied</option><option value="failure">Failure</option>
          </SelectField>
        </div>
        <DataTable caption="Audit events" rows={events.rows} rowKey={(e) => e.id} error={events.error} onRetry={() => events.mutate()} pagination={events}
          onOpen={setOpen} empty={<EmptyState title="No event matches these filters" />} columns={[
            { key: "action", header: "Action", cell: (e) => actionLabel(e.action, e.outcome) },
            { key: "who", header: "User", cell: (e) => e.actor_label },
            { key: "outcome", header: "Outcome", cell: (e) => <StatusBadge status={e.outcome} /> },
            { key: "ip", header: "From", cell: (e) => <span className="font-mono text-[0.8125rem]">{e.ip_address ?? "System"}</span> },
            { key: "when", header: "When", className: "whitespace-nowrap", cell: (e) => dateTime(e.occurred_at) },
          ]} />
      </Panel>
      {open && (
        <Dialog title={actionLabel(open.action, open.outcome)} onClose={() => setOpen(null)}>
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
            <dt className="text-muted">Entry</dt><dd>{open.seq}</dd>
            <dt className="text-muted">When</dt><dd>{dateTime(open.occurred_at)}</dd>
            <dt className="text-muted">User</dt><dd className="break-all">{open.actor_label}</dd>
            <dt className="text-muted">Action code</dt><dd className="font-mono">{open.action}</dd>
            {open.resource_id && <><dt className="text-muted">Resource</dt><dd className="font-mono break-all">{open.resource_type} {open.resource_id}</dd></>}
            {open.request_id && <><dt className="text-muted">Request id</dt><dd className="font-mono break-all">{open.request_id}</dd></>}
          </dl>
          <h3 className="mt-5 mb-2 font-semibold">Details</h3>
          <pre className="overflow-x-auto rounded-md bg-page p-3 font-mono text-[0.8125rem]">{JSON.stringify(open.details, null, 2)}</pre>
        </Dialog>
      )}
    </>
  );
}
