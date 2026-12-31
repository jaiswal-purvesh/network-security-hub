"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type BusinessApplication, type ChangeStageSetting, type ChangePerson } from "@/lib/api/client";

export default function ChangeApprovalsPage() {
  return <Guard permission="change:configure"><ChangeApprovals /></Guard>;
}

function ChangeApprovals() {
  const stages = useSWR<ChangeStageSetting[]>("/change-stages");
  const applications = useSWR<BusinessApplication[]>("/applications");
  const [stage, setStage] = useState<ChangeStageSetting | null>(null);
  const [app, setApp] = useState<BusinessApplication | "new" | null>(null);
  return (
    <>
      <PageHeader title="Change approvals" description="Who approves firewall changes, and who owns each application. A new setting applies to requests submitted from then on. People count here after their first sign-in." />
      <div className="space-y-5">
        <Panel title="Approval stages" flush>
          <DataTable caption="Approval stages" rows={stages.data} rowKey={(s) => s.code} error={stages.error} onRetry={() => stages.mutate()} onOpen={setStage} empty={<EmptyState title="No stages" />} columns={[
            { key: "name", header: "Stage", cell: (s) => `${s.position}. ${s.name}` },
            { key: "on", header: "Used", cell: (s) => <Badge tone={s.enabled ? "ok" : "idle"}>{s.enabled ? "Yes" : "No"}</Badge> },
            { key: "who", header: "Who decides", cell: (s) => s.code === "application_owner" ? "The owner of the application" : <>{s.group_id ? <span className="font-mono text-[0.8125rem] break-all">{s.group_id}</span> : "Every change approver"}<span className={`block ${s.approvers ? "text-muted" : "font-medium text-critical"}`}>{s.approvers === 0 ? "Nobody can decide" : `${s.approvers} ${s.approvers === 1 ? "person" : "people"}`}</span></> },
            { key: "due", header: "Time to decide", className: "whitespace-nowrap", cell: (s) => `${s.due_hours} hours, emergency ${s.emergency_due_hours}` },
            { key: "emergency", header: "In an emergency", cell: (s) => s.emergency_timing === "before" ? "Decides before the deployment" : "Reviews within two days" },
          ]} />
        </Panel>
        <Panel title="Applications" flush action={<Button variant="primary" onClick={() => setApp("new")}>Add application</Button>}>
          <DataTable caption="Applications" rows={applications.data} rowKey={(a) => a.id} error={applications.error} onRetry={() => applications.mutate()} onOpen={setApp} empty={<EmptyState title="No applications yet">A change request needs an application with an owner.</EmptyState>} columns={[
            { key: "name", header: "Application", cell: (a) => a.name },
            { key: "owner", header: "Owner", cell: (a) => <>{a.owner.display_name}{!a.owner_active && <span className="ml-2"><Badge tone="critical">Disabled user</Badge></span>}<span className="block text-muted">{a.owner.email}</span></> },
            { key: "description", header: "Description", cell: (a) => a.description },
            { key: "active", header: "In use", cell: (a) => <Badge tone={a.is_active ? "ok" : "idle"}>{a.is_active ? "Yes" : "No"}</Badge> },
          ]} />
        </Panel>
      </div>
      {stage && <StageDialog key={stage.code} stage={stage} onClose={() => setStage(null)} onSaved={() => stages.mutate()} />}
      {app && <ApplicationDialog key={app === "new" ? "new" : app.id} app={app === "new" ? null : app} onClose={() => setApp(null)} onSaved={() => applications.mutate()} />}
    </>
  );
}

function useSave(onSaved: () => Promise<unknown>, onClose: () => void) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const save = async (e: FormEvent, done: string, call: () => Promise<unknown>) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try { await call(); await onSaved(); toast(done); onClose(); } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return { busy, problem, save };
}

function StageDialog({ stage, onClose, onSaved }: { stage: ChangeStageSetting; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [f, setF] = useState({ enabled: stage.enabled, group_id: stage.group_id ?? "", escalation_group_id: stage.escalation_group_id ?? "", due_hours: String(stage.due_hours), emergency_due_hours: String(stage.emergency_due_hours), emergency_timing: stage.emergency_timing as string });
  const { busy, problem, save } = useSave(onSaved, onClose);
  const text = (key: keyof typeof f) => ({ value: f[key] as string, onChange: (e: { target: { value: string } }) => setF({ ...f, [key]: e.target.value }) });
  const owner = stage.code === "application_owner";
  const group = { pattern: "[A-Za-z0-9\\-]{3,100}", autoCapitalize: "none", spellCheck: false, maxLength: 100 };
  return (
    <Dialog title={stage.name} onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => save(e, "Stage saved", () => api(`/change-stages/${stage.code}`, { method: "PUT", version: stage.revision, body: { ...f, group_id: owner ? null : f.group_id, due_hours: Number(f.due_hours), emergency_due_hours: Number(f.emergency_due_hours) } }))}>
        <CheckboxField label="Use this stage" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} hint="At least two stages have to stay in use" />
        {!owner && <TextField label="Entra group that decides (object ID)" {...group} {...text("group_id")} hint="Its members also need the role Change Approver. Empty means every change approver." />}
        <TextField label="Entra group for escalations (object ID)" {...group} {...text("escalation_group_id")} hint="May decide as well once the stage is overdue or was escalated. Members need the role Change Approver." />
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField label="Time to decide (hours)" type="number" min={1} max={720} required {...text("due_hours")} />
          <TextField label="In an emergency (hours)" type="number" min={1} max={720} required {...text("emergency_due_hours")} />
        </div>
        <SelectField label="For an emergency change" {...text("emergency_timing")}><option value="before">Decides before the deployment</option><option value="after">Reviews within two days after it</option></SelectField>
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>Save stage</Button>
      </form>
    </Dialog>
  );
}

function ApplicationDialog({ app, onClose, onSaved }: { app: BusinessApplication | null; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const { data: people } = useSWR<ChangePerson[]>("/applications/owners");
  const [f, setF] = useState({ name: app?.name ?? "", description: app?.description ?? "", owner_id: app?.owner.id ?? "", is_active: app?.is_active ?? true });
  const { busy, problem, save } = useSave(onSaved, onClose);
  return (
    <Dialog title={app ? app.name : "Add application"} onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => save(e, "Application saved", () => api(app ? `/applications/${app.id}` : "/applications", { method: app ? "PUT" : "POST", version: app?.revision, body: f }))}>
        <TextField label="Application name" required minLength={2} maxLength={100} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
        <SelectField label="Owner" required value={f.owner_id} onChange={(e) => setF({ ...f, owner_id: e.target.value })} hint="People appear here after their first sign-in. The owner decides on every change for this application.">
          <option value="">Choose</option>{people?.map((p) => <option key={p.id} value={p.id}>{p.display_name}, {p.email}</option>)}
        </SelectField>
        <TextField label="Description" maxLength={500} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
        <CheckboxField label="In use" checked={f.is_active} onChange={(e) => setF({ ...f, is_active: e.target.checked })} hint="New requests can only be made for applications in use" />
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>Save application</Button>
      </form>
    </Dialog>
  );
}
