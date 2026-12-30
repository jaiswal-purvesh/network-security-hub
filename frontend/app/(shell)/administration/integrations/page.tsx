"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Integration, type IntegrationType } from "@/lib/api/client";
import { useCan } from "@/lib/session";

export default function IntegrationsPage() {
  return <Guard permission="integration:view"><Integrations /></Guard>;
}

function Integrations() {
  const router = useRouter();
  const open = useSearchParams().get("open");
  const manage = useCan()("integration:manage");
  const { data, error, mutate } = useSWR<Integration[]>("/integrations");
  const { data: types } = useSWR<IntegrationType[]>("/integrations/types");
  const show = (id: string | null) => router.replace(id ? `/administration/integrations?open=${id}` : "/administration/integrations", { scroll: false });
  const selected = data?.find((i) => i.id === open);
  return (
    <>
      <PageHeader title="Integrations" description="Systems the Hub will read from. You can register them now. They connect when their connector is delivered."
        action={manage && <Button variant="primary" onClick={() => show("new")}>Add integration</Button>} />
      <Panel flush>
        <DataTable caption="Integrations" rows={data} rowKey={(i) => i.id} error={error} onRetry={() => mutate()} onOpen={(i) => show(i.id)}
          empty={<EmptyState title="No systems registered">Add your Panorama first. It is the first connector on the roadmap.</EmptyState>} columns={[
            { key: "name", header: "Name", cell: (i) => i.name },
            { key: "type", header: "Type", cell: (i) => i.type_name },
            { key: "address", header: "Address", cell: (i) => (i.base_url ? <span className="font-mono text-[0.8125rem]">{i.base_url}</span> : "Not needed") },
            { key: "status", header: "Status", cell: (i) => <StatusBadge status={i.status} /> },
            { key: "verification", header: "Verification", cell: (i) => <StatusBadge status={i.verification} /> },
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
  const [form, setForm] = useState({
    name: integration?.name ?? "", type: integration?.type ?? types[0]!.code, base_url: integration?.base_url ?? "",
    description: integration?.description ?? "", vault: credential?.vault_name ?? "", secret: credential?.secret_name ?? "",
    enabled: integration?.status !== "disabled",
  });
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [problem, setProblem] = useState("");
  const type = types.find((t) => t.code === form.type)!;
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });

  const run = async (done: string, call: () => Promise<unknown>) => {
    setBusy(true); setProblem("");
    try { await call(); await onSaved(); toast(done); onClose(); } catch (e) { setProblem(errorText(e)); setBusy(false); }
  };
  const save = (e: FormEvent) => {
    e.preventDefault();
    if (Boolean(form.vault) !== Boolean(form.secret)) { setProblem("Give both the vault and the secret name, or leave both empty."); return; }
    const body = {
      name: form.name, base_url: type.needs_address ? form.base_url : null, description: form.description,
      credential: form.vault ? { vault_name: form.vault, secret_name: form.secret, expires_at: credential?.expires_at ?? null } : null,
    };
    void run(integration ? "Integration saved" : "Integration added", () => integration
      ? api(`/integrations/${integration.id}`, { method: "PUT", version: integration.version, body: { ...body, enabled: form.enabled } })
      : api("/integrations", { method: "POST", body: { ...body, type: form.type } }));
  };

  return (
    <Dialog title={integration ? integration.name : "Add integration"} onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        <fieldset disabled={readOnly} className="space-y-4">
          <SelectField label="Type" value={form.type} onChange={set("type")} disabled={Boolean(integration)}
            hint={type.connector_available ? undefined : `The connector arrives in Phase ${type.phase}. Until then this is a record only.`}>
            {types.map((t) => <option key={t.code} value={t.code}>{t.name}</option>)}
          </SelectField>
          <TextField label="Name" required minLength={2} maxLength={100} value={form.name} onChange={set("name")} />
          {type.needs_address && <TextField label="Address" required type="url" pattern="https://.+" placeholder="https://panorama.example.com" value={form.base_url} onChange={set("base_url")} />}
          <TextField label="Description" maxLength={500} value={form.description} onChange={set("description")} />
          <fieldset className="space-y-3 rounded-md border border-line p-3">
            <legend className="px-1 text-sm font-medium">Read-only credential in Azure Key Vault</legend>
            <p className="text-sm text-muted">Only the location is stored. Never enter the API key or password itself.</p>
            <div className="grid gap-3 sm:grid-cols-2">
              <TextField label="Vault name" pattern="[A-Za-z][A-Za-z0-9\-]{1,22}[A-Za-z0-9]" value={form.vault} onChange={set("vault")} />
              <TextField label="Secret name" pattern="[A-Za-z0-9\-]{1,127}" value={form.secret} onChange={set("secret")} />
            </div>
          </fieldset>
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
