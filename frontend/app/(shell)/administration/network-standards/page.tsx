"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { CheckboxField, SelectField, TextAreaField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type NetworkStandards, type StandardsState, type StandardsVersion } from "@/lib/api/client";
import { dateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { DECISIONS, exampleStandards, fromPairs, pairKey, PLACES, toPairs, type Decision, type Place, type PortLine } from "@/lib/validation";

const SELECT = "min-h-8 w-full min-w-28 rounded-md border border-field bg-surface px-1.5 text-[0.8125rem] disabled:bg-page disabled:text-ink";
const places = Object.entries(PLACES) as [Place, string][];

export default function StandardsPage() {
  return <Guard permission="ticket:view"><Standards /></Guard>;
}

function Standards() {
  const { data, error, mutate } = useSWR<StandardsState>("/network-standards", { revalidateOnFocus: false });
  const { data: versions, mutate: again } = useSWR<StandardsVersion[]>("/network-standards/versions");
  return (
    <>
      <PageHeader title="Network standards" description="Every network rule of a RITM is checked against these. A standard that is not set does not pass: its check says “Unable to verify”." />
      {error && !data && <ErrorState error={error} onRetry={() => mutate()} />}
      {data && <Editor key={data.version} state={data} onSaved={(n) => { void mutate(n, { revalidate: false }); void again(); }} />}
      {versions && versions.length > 0 && <Panel title="Versions" flush className="mt-5"><DataTable caption="Versions of the standards" rows={versions} rowKey={(v) => String(v.version)} empty={<EmptyState title="None" />} columns={[
        { key: "version", header: "Version", cell: (v) => v.version }, { key: "when", header: "Saved", className: "whitespace-nowrap", cell: (v) => dateTime(v.changed_at) }, { key: "who", header: "By", className: "whitespace-nowrap", cell: (v) => v.changed_by }, { key: "comment", header: "Why", cell: (v) => v.comment }]} /></Panel>}
    </>
  );
}

const number = (text: string) => (text.trim() === "" ? null : Number(text));

function Editor({ state, onSaved }: { state: StandardsState; onSaved: (n: StandardsState) => void }) {
  const may = useCan()("standards:manage");
  const toast = useToast();
  const [s, setS] = useState<NetworkStandards>(state.content);
  const [pairs, setPairs] = useState<Record<string, Decision | "">>(() => toPairs(state.content.environments));
  const [ports, setPorts] = useState<PortLine[]>(() => (state.content.ports ?? []).map((p) => ({ service: p.service.toUpperCase(), name: p.name ?? "", decision: p.decision })));
  const [names, setNames] = useState((state.content.ssl_bypass_names ?? []).join("\n"));
  const [comment, setComment] = useState("");
  const [example, setExample] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const change = (part: Partial<NetworkStandards>) => setS({ ...s, ...part });
  const fill = () => {
    const e = exampleStandards();
    setS(e); setPairs(toPairs(e.environments)); setPorts(e.ports!.map((p) => ({ service: p.service.toUpperCase(), name: p.name ?? "", decision: p.decision }))); setNames(""); setExample(true);
  };
  const save = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const content = { ...s, environments: fromPairs(pairs), ports: ports.filter((p) => p.service.trim()), ssl_bypass_names: names.split(/[\s,]+/).filter(Boolean) };
    try { onSaved(await api<StandardsState>("/network-standards", { method: "PUT", version: state.version, body: { content, comment } })); toast("Standards saved. Open tickets are validated again."); } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  const choice = (key: "other_ports" | "ssl_bypass" | "permanent_access" | "inspection_internet" | "inspection_internal", label: string, options: Record<string, string>, hint?: string) => (
    <SelectField label={label} hint={hint} value={s[key] ?? ""} disabled={!may} onChange={(e) => change({ [key]: e.target.value || null } as Partial<NetworkStandards>)}><option value="">Not set</option>{Object.entries(options).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
  );
  const needed = { required: "Required", not_required: "Not required" };
  return (
    <form onSubmit={save} className="space-y-5">
      {state.version === 0 && <div className="flex flex-wrap items-center justify-between gap-3 rounded-md bg-warn-tint px-4 py-2.5 text-sm text-warn"><p><strong className="font-semibold">No standard is set yet.</strong> Until then, no network rule can pass the validation.</p>{may && <Button onClick={fill}>Fill with an example</Button>}</div>}
      {example && <p className="rounded-md border border-petrol/30 bg-petrol-tint px-4 py-2.5 text-sm text-petrol-dark"><strong className="font-semibold">This is an example, not your standard.</strong> Compare every value with the rules of your company. Nothing is saved yet.</p>}
      <Panel title="Which environments may talk to each other" flush>
        <p className="px-4 pt-3 text-sm text-muted">Rows are the source, columns the destination.</p>
        <div className="overflow-x-auto p-4" tabIndex={0} role="region" aria-label="Pairs of environments"><table className="text-left text-sm">
          <thead><tr><th scope="col" className="pr-3 pb-2 font-medium text-muted">From</th>{places.map(([k, v]) => <th key={k} scope="col" className="px-1 pb-2 font-medium text-muted">{v}</th>)}</tr></thead>
          <tbody>{places.map(([a, from]) => <tr key={a}><th scope="row" className="py-1 pr-3 font-medium whitespace-nowrap">{from}</th>{places.map(([b, to]) => <td key={b} className="p-1">
            <select aria-label={`${from} to ${to}`} disabled={!may} value={pairs[pairKey(a, b)] ?? ""} onChange={(e) => setPairs({ ...pairs, [pairKey(a, b)]: e.target.value as Decision | "" })} className={`${SELECT} ${TINT[pairs[pairKey(a, b)] || "none"]}`}><option value="">Not set</option><option value="allowed">Allowed</option><option value="review">Review</option><option value="blocked">Blocked</option></select></td>)}</tr>)}</tbody>
        </table></div>
      </Panel>
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Panel title="Ports"><div className="space-y-4">
          {ports.length > 0 && <ul className="space-y-2">{ports.map((p, i) => <li key={i} className="grid grid-cols-[1fr_1fr_1fr_auto] items-end gap-2">
            <TextField label={`Port, line ${i + 1}`} hideLabel required value={p.service} placeholder="TCP/23" disabled={!may} className="font-mono" onChange={(e) => setPorts(ports.with(i, { ...p, service: e.target.value }))} />
            <TextField label={`Name, line ${i + 1}`} hideLabel value={p.name} placeholder="Telnet" maxLength={200} disabled={!may} onChange={(e) => setPorts(ports.with(i, { ...p, name: e.target.value }))} />
            <SelectField label={`Decision, line ${i + 1}`} hideLabel value={p.decision} disabled={!may} onChange={(e) => setPorts(ports.with(i, { ...p, decision: e.target.value as "review" }))}><option value="blocked">Blocked</option><option value="review">Needs a closer look</option></SelectField>
            {may && <Button variant="quiet" aria-label={`Remove line ${i + 1}`} onClick={() => setPorts(ports.toSpliced(i, 1))}>Remove</Button>}</li>)}</ul>}
          {may && <Button onClick={() => setPorts([...ports, { service: "", name: "", decision: "blocked" }])}>Add a port</Button>}
          {choice("other_ports", "All other ports", DECISIONS)}
        </div></Panel>
        <Panel title="Inspection by a firewall"><div className="space-y-4">
          {choice("inspection_internet", "Traffic to and from the internet", needed)}
          {choice("inspection_internal", "Traffic between networks of the company", needed, "Traffic inside one subnet is never inspected.")}
        </div></Panel>
        <Panel title="SSL inspection bypass"><div className="space-y-4">
          {choice("ssl_bypass", "A request to bypass the inspection", DECISIONS)}
          <TextAreaField label="Names that may always bypass it" hint="One in each line, for example *.bank.example" rows={3} value={names} disabled={!may} onChange={(e) => setNames(e.target.value)} />
        </div></Panel>
        <Panel title="Duration and reason"><div className="space-y-4">
          {choice("permanent_access", "Access without an end date", DECISIONS)}
          <Two><TextField label="Longest temporary access, in days" type="number" min={1} max={3650} value={s.max_days ?? ""} placeholder="Not set" disabled={!may} onChange={(e) => change({ max_days: number(e.target.value) })} />
            <TextField label="Shortest justification, in characters" type="number" min={1} max={500} value={s.justification_length ?? ""} placeholder="Not set" disabled={!may} onChange={(e) => change({ justification_length: number(e.target.value) })} /></Two>
        </div></Panel>
        <Panel title="Network data"><div className="space-y-4">
          <TextField label="Oldest network data that proves a path, in hours" type="number" required min={1} max={8760} value={s.max_age_hours ?? ""} disabled={!may} onChange={(e) => change({ max_age_hours: number(e.target.value) ?? undefined })} />
          <CheckboxField label="Look up destination names" hint="The Hub asks its name server for the address of a name in a ticket. The name server then sees these names." checked={s.resolve_names ?? false} disabled={!may} onChange={(e) => change({ resolve_names: e.target.checked })} />
        </div></Panel>
      </div>
      {may && <Panel title="Save"><div className="space-y-4">
        <TextField label="Why are you changing this" required minLength={3} maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>Save standards</Button>
      </div></Panel>}
    </form>
  );
}

const TINT: Record<Decision | "none", string> = { allowed: "text-ok", review: "text-warn", blocked: "text-critical", none: "text-muted" };
const Two = ({ children }: { children: ReactNode }) => <div className="grid gap-4 sm:grid-cols-2">{children}</div>;
