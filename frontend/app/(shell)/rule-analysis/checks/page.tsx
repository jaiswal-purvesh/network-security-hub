"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { AnalysisTabs } from "@/components/analysis/tabs";
import { Guard } from "@/components/guard";
import { SEVERITY_LABEL, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type SecurityCheck } from "@/lib/api/client";
import { useCan } from "@/lib/session";

const PARAMS: Record<string, string> = {
  widest_allowed_prefix: "Widest network that is allowed (prefix length, such as 16 for a /16)", ports: "Ports, separated by commas",
  applications: "Application names, separated by commas", most_ports: "Most ports that are allowed", days: "Days without a hit",
};
const label = (k: string) => PARAMS[k] ?? k.replaceAll("_", " ");
const words = (v: unknown) => (Array.isArray(v) ? v.join(", ") : String(v));

export default function ChecksPage() {
  return <Guard permission="analysis:view"><Checks /></Guard>;
}

function Checks() {
  const { data, error, mutate } = useSWR<SecurityCheck[]>("/assessment/checks");
  const [open, setOpen] = useState<string | null>(null);
  const check = data?.find((c) => c.code === open);
  return (
    <>
      <PageHeader title="Rule Analysis" description="Each check works on its own. The zones that face the internet and the ticket prefixes are under Administration, Settings." />
      <AnalysisTabs />
      <Panel flush>
        <DataTable caption="Security checks" rows={data} rowKey={(c) => c.code} error={error} onRetry={() => mutate()} onOpen={(c) => setOpen(c.code)} empty={<EmptyState title="No checks" />} columns={[
          { key: "title", header: "Check", className: "min-w-52", cell: (c) => c.title },
          { key: "category", header: "Category", cell: (c) => c.category },
          { key: "severity", header: "Severity", cell: (c) => <SeverityBadge severity={c.severity} /> },
          { key: "description", header: "What it reports", className: "min-w-80", cell: (c) => <>{c.description}{Object.entries(c.params).map(([k, v]) => <span key={k} className="mt-1 block text-muted">{label(k)}: {words(v)}</span>)}</> },
          { key: "state", header: "State", className: "whitespace-nowrap", cell: (c) => <><StatusBadge status={c.enabled ? "enabled" : "disabled"} />{c.revision > 0 && <span className="block text-muted">Changed</span>}</> },
        ]} />
      </Panel>
      {check && <CheckDialog key={check.code} check={check} onClose={() => setOpen(null)} onSaved={() => mutate()} />}
    </>
  );
}

function CheckDialog({ check, onClose, onSaved }: { check: SecurityCheck; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const may = useCan()("assessment:manage");
  const toast = useToast();
  const [version] = useState(check.revision);
  const [enabled, setEnabled] = useState(check.enabled);
  const [severity, setSeverity] = useState<string>(check.severity);
  const [params, setParams] = useState(() => Object.fromEntries(Object.entries(check.params).map(([k, v]) => [k, words(v)])));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const save = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const typed = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, Array.isArray(check.default_params[k]) ? v.split(",").map((x) => x.trim()).filter(Boolean) : Number(v)]));
    try { await api(`/assessment/checks/${check.code}`, { method: "PUT", version, body: { enabled, severity, params: typed } }); await onSaved(); toast("Check saved. The rules are assessed again within a few minutes."); onClose(); }
    catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  const reset = () => { setEnabled(true); setSeverity(check.default_severity); setParams(Object.fromEntries(Object.entries(check.default_params).map(([k, v]) => [k, words(v)]))); };
  return (
    <Dialog title={check.title} onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        <p className="text-sm">{check.description}</p>
        <p className="text-sm text-muted">{check.remediation}</p>
        <fieldset disabled={!may} className="space-y-4">
          <CheckboxField label="Enabled" hint="When it is switched off, its open findings are marked as fixed. Their history stays." checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          <SelectField label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>{Object.entries(SEVERITY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}{k === check.default_severity ? " (default)" : ""}</option>)}</SelectField>
          {Object.entries(params).map(([k, v]) => <TextField key={k} label={label(k)} required={!Array.isArray(check.default_params[k])} type={Array.isArray(check.default_params[k]) ? "text" : "number"} value={v} onChange={(e) => setParams({ ...params, [k]: e.target.value })} />)}
        </fieldset>
        <InlineError>{problem}</InlineError>
        {may && <div className="flex flex-wrap gap-2"><Button type="submit" variant="primary" busy={busy}>Save check</Button><Button onClick={reset}>Use the defaults</Button></div>}
      </form>
    </Dialog>
  );
}
