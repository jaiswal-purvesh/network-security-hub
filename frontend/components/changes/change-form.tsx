"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { CheckList } from "@/components/changes/check-list";
import { Button } from "@/components/ui/button";
import { CheckboxField, SelectField, TextAreaField, TextField } from "@/components/ui/form";
import { Panel } from "@/components/ui/panel";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type BusinessApplication, type Change, type ChangeValidation, type Firewall, type Page, type Rule, type Scope } from "@/lib/api/client";
import { CHANGE_TYPES, entries, localTime, PRIORITIES } from "@/lib/changes";
import { ENVIRONMENTS } from "@/lib/format";
import { useDebounced } from "@/lib/use-debounced";

const literal = (names: string[]) => names.filter((n) => n === "any" || /^[\d.:a-f/-]+$/i.test(n)).join("\n");
const blank = (rule?: Rule) => ({
  change_type: rule ? "modify" : "add", emergency: false, priority: "normal", application_id: "", environment: "production", scope_id: rule?.scope_id ?? "", rule_id: rule?.id ?? "",
  sources: rule ? literal(rule.sources) : "", destinations: rule ? literal(rule.destinations) : "", protocol: "tcp", ports: "",
  applications: rule && !rule.applications.includes("any") ? rule.applications.join(", ") : "", source_zones: rule?.source_zones.join(", ") ?? "", destination_zones: rule?.destination_zones.join(", ") ?? "",
  targets: [] as string[], business_justification: "", implementation_at: "", expires_on: "", implementation_plan: "", rollback_plan: "", ticket: "",
});
type Form = ReturnType<typeof blank>;

const from = (c: Change): Form => ({
  change_type: c.change_type, emergency: c.emergency, priority: c.priority, application_id: c.application_id, environment: c.environment, scope_id: c.scope_id, rule_id: c.rule_id ?? "",
  sources: c.sources.join("\n"), destinations: c.destinations.join("\n"), protocol: c.protocol ?? "tcp", ports: c.ports, applications: c.applications.join(", "),
  source_zones: c.source_zones.join(", "), destination_zones: c.destination_zones.join(", "), targets: c.targets, business_justification: c.business_justification,
  implementation_at: localTime(c.implementation_at), expires_on: c.expires_on ?? "", implementation_plan: c.implementation_plan, rollback_plan: c.rollback_plan, ticket: c.ticket ?? "",
});

function body(f: Form) {
  const traffic = f.change_type === "add" || f.change_type === "modify";
  const list = (text: string) => (traffic ? entries(text) : []);
  return {
    change_type: f.change_type, emergency: f.emergency, priority: f.priority, application_id: f.application_id, environment: f.environment, scope_id: f.scope_id,
    rule_id: f.change_type === "add" ? null : f.rule_id || null, targets: f.change_type === "add" ? f.targets : [],
    sources: list(f.sources), destinations: list(f.destinations), applications: list(f.applications), source_zones: list(f.source_zones), destination_zones: list(f.destination_zones),
    protocol: traffic ? f.protocol : null, ports: traffic && f.protocol !== "icmp" ? f.ports : "",
    business_justification: f.business_justification, implementation_plan: f.implementation_plan, rollback_plan: f.rollback_plan,
    implementation_at: new Date(f.implementation_at).toISOString(), expires_on: traffic && f.expires_on ? f.expires_on : null, ticket: f.ticket,
  };
}

export function ChangeForm({ change, rule }: { change?: Change; rule?: Rule }) {
  const router = useRouter();
  const toast = useToast();
  const { data: applications } = useSWR<BusinessApplication[]>("/applications?active=true");
  const { data: scopes } = useSWR<Scope[]>("/scopes");
  const [f, setF] = useState<Form>(change ? from(change) : blank(rule));
  const [busy, setBusy] = useState<string | null>(null);
  const [problem, setProblem] = useState("");
  const [checked, setChecked] = useState<{ form: Form; result: ChangeValidation } | null>(null);
  const { data: firewalls } = useSWR<Page<Firewall>>(f.scope_id && f.change_type === "add" ? `/firewalls?limit=200&scope=${f.scope_id}` : null);
  const traffic = f.change_type === "add" || f.change_type === "modify";
  const text = (key: keyof Form) => ({ value: f[key] as string, onChange: (e: { target: { value: string } }) => setF({ ...f, [key]: e.target.value }) });
  const groups = (scopes ?? []).filter((s) => s.kind === "device_group");
  const owner = applications?.find((a) => a.id === f.application_id)?.owner.display_name;
  const result = checked?.form === f ? checked.result : null;

  const act = async (what: "check" | "draft" | "submit") => {
    setBusy(what); setProblem("");
    try {
      if (what === "check") {
        const found = await api<ChangeValidation>(`/changes/validate${change ? `?change_id=${change.id}` : ""}`, { method: "POST", body: body(f) });
        setChecked({ form: f, result: found });
        setBusy(null);
        return;
      }
      let saved = await api<Change>(change ? `/changes/${change.id}` : "/changes", { method: change ? "PUT" : "POST", version: change?.revision, body: body(f) });
      if (what === "submit") {
        try { saved = await api<Change>(`/changes/${saved.id}/submit`, { method: "POST", version: saved.revision, body: { comment: "" } }); toast(`${saved.code} submitted`); }
        catch (e) { toast(`${saved.code} is saved as a draft. ${errorText(e)}`.slice(0, 200)); }
      } else toast(`${saved.code} saved as a draft`);
      router.push(`/changes/${saved.id}`);
    } catch (e) { setProblem(errorText(e)); setBusy(null); }
  };
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void act(((e.nativeEvent as SubmitEvent).submitter as HTMLButtonElement).value as "check" | "draft" | "submit");
  };

  return (
    <form onSubmit={submit} className="grid items-start gap-5 xl:grid-cols-[3fr_2fr]">
      <div className="space-y-5">
        <Panel title="Change">
          <div className="grid gap-4 sm:grid-cols-2">
            <SelectField label="Change type" value={f.change_type} onChange={(e) => setF({ ...f, change_type: e.target.value })}>{Object.entries(CHANGE_TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            <SelectField label="Business priority" {...text("priority")}>{Object.entries(PRIORITIES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            <SelectField label="Application name" required {...text("application_id")} hint={owner ? `Application owner: ${owner}` : applications?.length === 0 ? "No applications yet. A platform administrator adds them." : "The owner decides first"}>
              <option value="">Choose</option>{applications?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </SelectField>
            <SelectField label="Environment" {...text("environment")}>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</SelectField>
            <SelectField label="Firewalls: device group" required value={f.scope_id} onChange={(e) => setF({ ...f, scope_id: e.target.value, targets: [], rule_id: "" })} hint="Every firewall of the group and of the groups below it gets the rule">
              <option value="">Choose</option>{groups.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.integration_name})</option>)}
            </SelectField>
          </div>
          {f.change_type === "add" && !!firewalls?.items.length && (
            <details className="mt-4" open={f.targets.length > 0}>
              <summary className="cursor-pointer text-sm font-medium text-petrol">Only on some firewalls of the group{f.targets.length ? `: ${f.targets.length} chosen` : ""}</summary>
              <div className="mt-2 grid gap-2 sm:grid-cols-2">{firewalls.items.map((w) => w.serial && <CheckboxField key={w.id} label={w.hostname} checked={f.targets.includes(w.serial)} onChange={(e) => setF({ ...f, targets: e.target.checked ? [...f.targets, w.serial!] : f.targets.filter((t) => t !== w.serial) })} />)}</div>
            </details>
          )}
          {f.change_type !== "add" && <RulePicker scope={f.scope_id} value={f.rule_id} known={change?.rule_name ?? rule?.name} onPick={(r) => setF({ ...f, rule_id: r.id })} />}
          <div className="mt-4"><CheckboxField label="Emergency change" checked={f.emergency} onChange={(e) => setF({ ...f, emergency: e.target.checked })} hint="Fewer approvals before the deployment, and the others review it within two days. Every approver is told at once." /></div>
        </Panel>
        {traffic && (
          <Panel title="Access">
            <div className="grid gap-4 sm:grid-cols-2">
              <TextAreaField label="Source IP or CIDR" rows={3} required {...text("sources")} hint="One on each line, such as 10.10.40.0/24" />
              <TextAreaField label="Destination IP or CIDR" rows={3} required {...text("destinations")} hint="One on each line, such as 10.20.40.15" />
              <TextField label="Source zone" required {...text("source_zones")} maxLength={300} />
              <TextField label="Destination zone" required {...text("destination_zones")} maxLength={300} />
              <SelectField label="Protocol" {...text("protocol")}><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></SelectField>
              {f.protocol !== "icmp" && <TextField label="Port" required {...text("ports")} maxLength={200} hint="443, 8000-8100 or several with commas" />}
              <TextField label="Application (App-ID)" {...text("applications")} maxLength={400} hint="Such as ssl or ms-sql-db. Empty means any." />
            </div>
            {f.change_type === "modify" && <p className="mt-4 rounded-md bg-petrol-tint px-3 py-2 text-sm text-petrol-dark">Enter the rule as it should be afterwards. These values replace the current ones. Everything else in the rule stays.</p>}
          </Panel>
        )}
        <Panel title="Reason and plan">
          <div className="space-y-4">
            <TextAreaField label="Business justification" rows={3} required className="!font-sans" maxLength={4000} {...text("business_justification")} />
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField label="Implementation date" type="datetime-local" required {...text("implementation_at")} hint="Nothing is deployed before this time" />
              {traffic && <TextField label="Expiry date" type="date" {...text("expires_on")} hint="Leave empty only for permanent access" />}
              <TextField label="ServiceNow change number" {...text("ticket")} pattern="[Cc][Hh][Gg][0-9]{4,12}" placeholder="CHG0040112" hint="Needed for the last approval at the latest" />
            </div>
            <TextAreaField label="Implementation plan" rows={2} required className="!font-sans" maxLength={4000} {...text("implementation_plan")} />
            <TextAreaField label="Rollback plan" rows={2} required className="!font-sans" maxLength={4000} {...text("rollback_plan")} />
          </div>
        </Panel>
        <InlineError>{problem}</InlineError>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" value="check" busy={busy === "check"} disabled={!!busy}>Check the request</Button>
          <Button type="submit" value="submit" variant="primary" busy={busy === "submit"} disabled={!!busy || result?.blocked}>{change?.status === "rejected" ? "Save and resubmit" : "Submit for approval"}</Button>
          <Button type="submit" value="draft" busy={busy === "draft"} disabled={!!busy}>Save draft</Button>
        </div>
      </div>
      <Panel title="Validation" flush className="xl:sticky xl:top-18">
        {result ? (
          <><p role="status" className={`border-b border-line px-4 py-2.5 text-sm font-medium ${result.blocked ? "text-critical" : "text-ok"}`}>{result.blocked ? "The request cannot be submitted like this" : "The request can be submitted"}</p><CheckList checks={result.results} /></>
        ) : <p className="px-4 py-6 text-sm text-muted">{checked ? "You changed the request. Check it again." : "Check the request to compare it with the rules the Hub last read. It is checked again when you submit it, and against the live configuration before the deployment."}</p>}
      </Panel>
    </form>
  );
}

function RulePicker({ scope, value, known, onPick }: { scope: string; value: string; known?: string; onPick: (r: Rule) => void }) {
  const [text, setText] = useState("");
  const [name, setName] = useState(value ? known : undefined);
  const q = useDebounced(text.trim());
  const { data } = useSWR<Page<Rule>>(scope ? `/firewall-rules?kind=security&limit=8&scope=${scope}&q=${encodeURIComponent(q)}` : null, { keepPreviousData: true });
  if (!scope) return <p className="mt-4 text-sm text-muted">Choose the device group first, then the rule.</p>;
  return (
    <div className="mt-4 space-y-2">
      <TextField label="Existing rule" value={text} onChange={(e) => setText(e.target.value)} hint={value && name ? `Chosen: ${name}` : "Search by name or address, then choose one"} />
      <ul aria-label="Matching rules" className="max-h-56 divide-y divide-line overflow-y-auto rounded-md border border-line">
        {data?.items.map((r) => (
          <li key={r.id}><button type="button" aria-pressed={r.id === value} onClick={() => { onPick(r); setName(r.name); }} className={`block w-full px-3 py-2 text-left text-sm ${r.id === value ? "bg-petrol-tint font-medium text-petrol-dark" : "hover:bg-page"}`}>{r.name}<span className="block font-normal text-muted">{r.sources.slice(0, 2).join(", ")} to {r.destinations.slice(0, 2).join(", ")}</span></button></li>
        ))}
        {data?.items.length === 0 && <li className="px-3 py-2 text-sm text-muted">No rule matches</li>}
      </ul>
    </div>
  );
}
