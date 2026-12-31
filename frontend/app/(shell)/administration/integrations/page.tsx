"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, SelectField, TextAreaField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Integration, type IntegrationType, type Job } from "@/lib/api/client";
import { dateTime, every } from "@/lib/format";
import { useCan } from "@/lib/session";

const INTERVALS = [15, 30, 60, 120, 240, 480, 720, 1440, 0];

export default function IntegrationsPage() {
  return <Guard permission="integration:view"><Integrations /></Guard>;
}

function Integrations() {
  const router = useRouter();
  const open = useSearchParams().get("open");
  const manage = useCan()("integration:manage");
  const { data, error, mutate } = useSWR<Integration[]>("/integrations", { refreshInterval: 5000 });
  const { data: types } = useSWR<IntegrationType[]>("/integrations/types");
  const show = (id: string | null) => router.replace(id ? `/administration/integrations?open=${id}` : "/administration/integrations", { scroll: false });
  const selected = data?.find((i) => i.id === open);
  return (
    <>
      <PageHeader title="Integrations" description="Systems the Hub reads from. Panorama, standalone Palo Alto firewalls and ServiceNow can connect now. Other types can be registered and connect when their connector is delivered."
        action={manage && <Button variant="primary" onClick={() => show("new")}>Add integration</Button>} />
      <Panel flush>
        <DataTable caption="Integrations" rows={data} rowKey={(i) => i.id} error={error} onRetry={() => mutate()} onOpen={(i) => show(i.id)}
          empty={<EmptyState title="No systems registered">Add your Panorama first. It is the first connector on the roadmap.</EmptyState>} columns={[
            { key: "name", header: "Name", cell: (i) => i.name },
            { key: "type", header: "Type", cell: (i) => i.type_name },
            { key: "address", header: "Address", cell: (i) => (i.base_url ? <span className="font-mono text-[0.8125rem]">{i.base_url}</span> : "Not needed") },
            { key: "status", header: "Status", cell: (i) => <StatusBadge status={i.status} /> },
            { key: "origin", header: "Data", cell: (i) => <StatusBadge status={i.data_origin === "live" ? i.verification : i.data_origin} /> },
            { key: "synced", header: "Last synchronised", className: "whitespace-nowrap", cell: (i) => dateTime(i.last_synced_at) },
            { key: "connector", header: "Connector", className: "whitespace-nowrap", cell: (i) => (i.connector_available ? "Available" : `Phase ${i.connector_phase}`) },
          ]} />
      </Panel>
      {types && (open === "new" || selected) && (
        <IntegrationDialog key={open} integration={selected} types={types} readOnly={!manage} onClose={() => show(null)} onSaved={() => mutate()} />
      )}
    </>
  );
}

function IntegrationDialog({ integration, types, readOnly, onClose, onSaved }: {
  integration?: Integration; types: IntegrationType[]; readOnly: boolean; onClose: () => void; onSaved: () => Promise<unknown>;
}) {
  const toast = useToast();
  const credential = integration?.credentials.find((c) => c.purpose === "read");
  const writing = integration?.credentials.find((c) => c.purpose === "write");
  const [form, setForm] = useState({
    writeVault: writing?.vault_name ?? "", writeSecret: writing?.secret_name ?? "", account: writing?.account_name ?? "",
    name: integration?.name ?? "", type: integration?.type ?? types[0]!.code, base_url: integration?.base_url ?? "",
    description: integration?.description ?? "", ca: integration?.ca_certificate ?? "", vault: credential?.vault_name ?? "", reader: credential?.account_name ?? "", signIn: integration?.sign_in ?? "oauth", secret: credential?.secret_name ?? "",
    enabled: integration?.status !== "disabled", interval: String(integration?.sync_interval_minutes ?? 60),
  });
  const simulated = integration !== undefined && integration.data_origin !== "live";
  const maySync = useCan()("integration:sync");
  // The version that was opened. The list refreshes itself, and a newer version must not slip in unseen.
  const [version] = useState(integration?.version);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [problem, setProblem] = useState("");
  const type = types.find((t) => t.code === form.type)!;
  const snow = type.code === "servicenow";
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });

  const run = async (done: string, call: () => Promise<unknown>) => {
    setBusy(true); setProblem("");
    try { await call(); await onSaved(); toast(done); onClose(); } catch (e) { setProblem(errorText(e)); setBusy(false); }
  };
  const start = async (what: "test" | "sync", done: string) => {
    setBusy(true); setProblem("");
    try { await api<Job>(`/integrations/${integration!.id}/${what}`, { method: "POST" }); toast(done); await onSaved(); } catch (e) { setProblem(errorText(e)); }
    setBusy(false);
  };
  const save = (e: FormEvent) => {
    e.preventDefault();
    if (Boolean(form.vault) !== Boolean(form.secret)) { setProblem("Give both the vault and the secret name, or leave both empty."); return; }
    const body = {
      name: form.name, base_url: type.needs_address ? form.base_url : null, description: form.description, sync_interval_minutes: Number(form.interval), ca_certificate: form.ca || null,
      credential: form.vault ? { vault_name: form.vault, secret_name: form.secret, account_name: snow ? form.reader : null, expires_at: credential?.expires_at ?? null } : null,
      sign_in: snow ? form.signIn : null,
      write_credential: (type.code === "panorama" || snow) && form.writeVault ? { vault_name: form.writeVault, secret_name: form.writeSecret, account_name: form.account, expires_at: writing?.expires_at ?? null } : null,
    };
    void run(integration ? "Integration saved" : "Integration added", () => integration
      ? api(`/integrations/${integration.id}`, { method: "PUT", version, body: { ...body, enabled: form.enabled } })
      : api("/integrations", { method: "POST", body: { ...body, type: form.type } }));
  };

  return (
    <Dialog title={integration ? integration.name : "Add integration"} onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        {integration && (
          <div className="rounded-md bg-page p-3 text-sm">
            <p className="flex flex-wrap items-center gap-2"><StatusBadge status={integration.status} />{simulated && <StatusBadge status={integration.data_origin} />}<span>{integration.status_detail ?? "Not contacted yet"}</span></p>
            <p className="mt-1.5 text-muted">Last checked: {dateTime(integration.last_checked_at)}. Last synchronised: {dateTime(integration.last_synced_at)}.{integration.next_sync_at && ` Next: ${dateTime(integration.next_sync_at)}.`}</p>
            {maySync && integration.connector_available && integration.status !== "disabled" && (
              <div className="mt-3 flex flex-wrap gap-2">
                <Button busy={busy} onClick={() => start("test", "Connection test started")}>Test connection</Button>
                <Button busy={busy} onClick={() => start("sync", "Synchronisation started")}>Synchronise now</Button>
              </div>
            )}
          </div>
        )}
        {simulated && <p className="text-sm text-muted">This entry delivers dummy data from the simulator. Its address cannot be changed, so dummy and real data never mix.</p>}
        <fieldset disabled={readOnly} className="space-y-4">
          <SelectField label="Type" value={form.type} onChange={set("type")} disabled={Boolean(integration)}
            hint={type.connector_available ? undefined : `The connector arrives in Phase ${type.phase}. Until then this is a record only.`}>
            {types.map((t) => <option key={t.code} value={t.code}>{t.name}</option>)}
          </SelectField>
          <TextField label="Name" required minLength={2} maxLength={100} value={form.name} onChange={set("name")} />
          {type.needs_address && <TextField label="Address" required type="url" pattern="https://.+" placeholder={snow ? "https://company.service-now.com" : "https://panorama.example.com"} value={form.base_url} onChange={set("base_url")} disabled={simulated} />}
          <TextField label="Description" maxLength={500} value={form.description} onChange={set("description")} />
          {type.connector_available && (
            <SelectField label="Synchronise" value={form.interval} onChange={set("interval")} hint="A failed synchronisation is tried again after 1, 5 and 15 minutes.">
              {INTERVALS.map((m) => <option key={m} value={m}>{every(m)}</option>)}
            </SelectField>
          )}
          {!simulated && <fieldset className="space-y-3 rounded-md border border-line p-3">
            <legend className="px-1 text-sm font-medium">Read-only credential in Azure Key Vault</legend>
            <p className="text-sm text-muted">Only the location is stored. Never enter the API key or password itself. {snow ? "Use an account that may only read requested items (sc_req_item) and their answers. docs/servicenow.md lists the rights." : "Use an account with the role Superuser (read-only)."}</p>
            {snow && <SelectField label="Sign in with" value={form.signIn} onChange={set("signIn")}><option value="oauth">OAuth client credentials (recommended)</option><option value="basic">User name and password</option></SelectField>}
            <div className="grid gap-3 sm:grid-cols-2">
              <TextField label="Vault name" pattern="[A-Za-z][A-Za-z0-9\-]{1,22}[A-Za-z0-9]" value={form.vault} onChange={set("vault")} />
              <TextField label="Secret name" pattern="[A-Za-z0-9\-]{1,127}" value={form.secret} onChange={set("secret")} />
              {snow && <TextField label={form.signIn === "oauth" ? "Client ID" : "User name"} required={!!form.vault} pattern="[A-Za-z0-9_.@\-]{1,63}" value={form.reader} onChange={set("reader")} />}
            </div>
          </fieldset>}
          {!simulated && (type.code === "panorama" || snow) && (
            <details className="rounded-md border border-line p-3" open={!!form.writeVault}>
              <summary className="cursor-pointer text-sm font-medium">{snow ? "Credential for work notes (optional)" : "Credential for approved changes (optional)"}</summary>
              <div className="mt-3 space-y-3">
                <p className="text-sm text-muted">{snow ? "Without it the Hub only reads. With it, people can add internal work notes to a ticket. The Hub never changes, closes or fulfils a ticket. It may be the same account." : "A separate Panorama account that only the executor uses. Keep it in a vault that the rest of the Hub cannot read. docs/change-management.md lists the rights it needs."}</p>
                <div className="grid gap-3 sm:grid-cols-3">
                  <TextField label={snow ? "Vault for work notes" : "Vault for changes"} pattern="[A-Za-z][A-Za-z0-9\-]{1,22}[A-Za-z0-9]" value={form.writeVault} onChange={set("writeVault")} />
                  <TextField label={snow ? "Secret for work notes" : "Secret for changes"} required={!!form.writeVault} pattern="[A-Za-z0-9\-]{1,127}" value={form.writeSecret} onChange={set("writeSecret")} />
                  <TextField label={snow ? (form.signIn === "oauth" ? "Client ID for work notes" : "User name for work notes") : "Account name"} required={!!form.writeVault} pattern="[A-Za-z0-9_.@\-]{1,63}" value={form.account} onChange={set("account")} />
                </div>
              </div>
            </details>
          )}
          {!simulated && type.needs_address && (
            <TextAreaField label="Certificate authority (optional)" hint="Needed when the system uses a certificate from your own certificate authority. Paste the public certificate in PEM format, never a private key."
              rows={4} value={form.ca} onChange={set("ca")} placeholder="-----BEGIN CERTIFICATE-----" />
          )}
          {integration && <CheckboxField label="Enabled" hint="A disabled integration keeps its record and is never synchronised." checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />}
        </fieldset>
        <InlineError>{problem}</InlineError>
        {!readOnly && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-4">
            <Button type="submit" variant="primary" busy={busy}>{integration ? "Save integration" : "Add integration"}</Button>
            {integration && (confirming
              ? <span className="flex items-center gap-2 text-sm">Remove it for good?
                  <Button variant="danger" busy={busy} onClick={() => run("Integration removed", () => api(`/integrations/${integration.id}`, { method: "DELETE" }))}>Remove</Button>
                  <Button onClick={() => setConfirming(false)}>Keep</Button></span>
              : <Button variant="danger" onClick={() => setConfirming(true)}>Remove integration</Button>)}
          </div>
        )}
      </form>
    </Dialog>
  );
}
