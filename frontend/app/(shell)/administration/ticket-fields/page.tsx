"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SelectField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type ServiceNowConnection, type TicketFields } from "@/lib/api/client";

export default function TicketFieldsPage() {
  return <Guard permission="ticket:configure"><Fields /></Guard>;
}

function Fields() {
  const { data: connections, error } = useSWR<ServiceNowConnection[]>("/tickets/connections");
  const [chosen, setChosen] = useState("");
  const id = chosen || connections?.[0]?.id;
  const { data, error: failed, mutate } = useSWR<TicketFields>(id ? `/ticket-fields/${id}` : null, { revalidateOnFocus: false });
  return (
    <>
      <PageHeader title="ServiceNow fields" description="Where the Hub finds each detail of a RITM. Every company names the questions of its order form differently." />
      {(error || failed) && <ErrorState error={error || failed} />}
      {connections?.length === 0 && <Panel><EmptyState title="No ServiceNow is connected">Add one under Integrations first.</EmptyState></Panel>}
      <div className="space-y-5">
        {(connections?.length ?? 0) > 1 && <div className="max-w-sm"><SelectField label="ServiceNow" value={id} onChange={(e) => setChosen(e.target.value)}>{connections!.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</SelectField></div>}
        {data && <Form key={`${data.integration_id}-${data.version}`} data={data} onSaved={(n) => mutate(n, { revalidate: false })} />}
      </div>
    </>
  );
}

function Form({ data, onSaved }: { data: TicketFields; onSaved: (n: TicketFields) => void }) {
  const toast = useToast();
  const [sources, setSources] = useState(() => Object.fromEntries(data.fields.map((f) => [f.code, f.source])));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [rules, setRules] = useState<Record<string, string>>(() => ({ table: data.rule_table, ...Object.fromEntries(data.rule_fields.map((f) => [f.code, f.source])) }));
  const changed = rules.table !== data.rule_table || data.rule_fields.some((f) => rules[f.code] !== f.source) || data.fields.some((f) => sources[f.code] !== f.source);
  const save = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try { onSaved(await api<TicketFields>(`/ticket-fields/${data.integration_id}`, { method: "PUT", version: data.version, body: { fields: sources, rules } })); toast("Fields saved. They apply the next time tickets are read."); } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <Panel title={data.name} action={data.data_origin !== "live" ? <StatusBadge status={data.data_origin} /> : undefined}>
      <form onSubmit={save} className="space-y-4">
        <div className="max-w-[75ch] space-y-1 text-sm text-muted">
          <p>For an answer from the order form, write <code className="font-mono text-ink">variables.</code> and the name of the question, for example <code className="font-mono text-ink">variables.source_ip</code>. For a column of the ticket, write its name, for example <code className="font-mono text-ink">assignment_group</code>.</p>
          <p>Leave a field empty when your ServiceNow does not have it. Source, destination, protocol and port are needed here only for tickets without a table of rules. A needed field that is empty is reported on every ticket.</p>
        </div>
        <div className="grid gap-x-6 gap-y-3 md:grid-cols-2">
          {data.fields.map((f) => (
            <label key={f.code} className="block text-sm"><span className="mb-1 block font-medium">{f.label}{f.needed && <span className="font-normal text-muted"> (needed)</span>}</span>
              <input value={sources[f.code]} maxLength={200} spellCheck={false} autoCapitalize="none" pattern="[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,3}" title="Small letters, digits, underscores and dots" placeholder="Not in this ServiceNow"
                onChange={(e) => setSources({ ...sources, [f.code]: e.target.value })} className="min-h-9 w-full rounded-md border border-field bg-surface px-2.5 py-1.5 font-mono text-[0.8125rem] placeholder:font-sans placeholder:text-sm placeholder:text-muted" />
            </label>
          ))}
        </div>
        <section className="space-y-3 border-t border-line pt-4">
          <h2 className="font-semibold">Network rules</h2>
          <p className="max-w-[75ch] text-sm text-muted">One ticket can hold up to 100 rules, in a table of the order form (a multi-row variable set). The Hub finds the table and its columns by their titles. Fill these in only when a title differs, with the internal name and without <code className="font-mono text-ink">variables.</code></p>
          <div className="grid gap-x-6 gap-y-3 md:grid-cols-2">
            {[{ code: "table", label: "Table" }, ...data.rule_fields].map((f) => (
              <label key={f.code} className="block text-sm"><span className="mb-1 block font-medium">{f.label}</span>
                <input value={rules[f.code]} maxLength={80} spellCheck={false} autoCapitalize="none" pattern="[A-Za-z0-9_]+" title="Letters, digits and underscores" placeholder={f.code === "table" ? "Found by its columns" : "Found by its title"}
                  onChange={(e) => setRules({ ...rules, [f.code]: e.target.value })} className="min-h-9 w-full rounded-md border border-field bg-surface px-2.5 py-1.5 font-mono text-[0.8125rem] placeholder:font-sans placeholder:text-sm placeholder:text-muted" />
              </label>
            ))}
          </div>
        </section>
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy} disabled={!changed}>Save fields</Button>
      </form>
    </Panel>
  );
}
