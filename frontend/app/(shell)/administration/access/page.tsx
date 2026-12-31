"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Access, type AccessRule, type EmergencyAccounts, type Scope } from "@/lib/api/client";
import { dateTime } from "@/lib/format";
import { scopeLabel, scopeTree } from "@/lib/scope-tree";
import { useCan } from "@/lib/session";

export default function AccessPage() {
  return <Guard permission="user:view"><AccessRules /></Guard>;
}

function AccessRules() {
  const { data, error, mutate } = useSWR<Access>("/access");
  const editable = useCan()("user:manage");
  const [open, setOpen] = useState<AccessRule | "new" | null>(null);
  const save = (next: Access) => mutate(next, { revalidate: false });
  if (error) return <ErrorState error={error} onRetry={() => mutate()} />;
  return (
    <>
      <PageHeader title="Access by device group" description="Roles decide what people can do. These rules decide which firewalls they see. Each rule links one Entra group to device groups, with everything below them."
        action={editable && data ? <Button variant="primary" onClick={() => setOpen("new")}>Add access rule</Button> : undefined} />
      <div className="space-y-5">
        {data && <Limit access={data} editable={editable} onSaved={save} />}
        <Panel title="Access rules" flush>
          <DataTable caption="Access rules" rows={data?.rules} rowKey={(r) => r.id} onOpen={editable ? setOpen : undefined}
            empty={<EmptyState title="No access rules yet">Add the first one before you switch the limit on.</EmptyState>} columns={[
              { key: "name", header: "Name", cell: (r) => r.name },
              { key: "group", header: "Entra group", cell: (r) => <span className="font-mono text-[0.8125rem] break-all">{r.group_id}</span> },
              { key: "sees", header: "Sees", cell: (r) => r.all_firewalls ? "All firewalls" : r.scopes.map((s) => s.name).join(", ") },
              { key: "users", header: "Users", cell: (r) => r.users },
            ]} />
        </Panel>
        <Emergency />
      </div>
      {open && <RuleDialog key={open === "new" ? "new" : open.id} rule={open === "new" ? null : open} onClose={() => setOpen(null)} onSaved={save} />}
    </>
  );
}

function Limit({ access, editable, onSaved }: { access: Access; editable: boolean; onSaved: (a: Access) => void }) {
  const toast = useToast();
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const left = access.without_access;
  const change = async () => {
    setBusy(true); setProblem("");
    try {
      onSaved(await api<Access>("/access", { method: "PUT", body: { limited: !access.limited } }));
      toast(access.limited ? "Limit switched off" : "Limit switched on"); setAsking(false);
    } catch (e) { setProblem(errorText(e)); }
    setBusy(false);
  };
  const people = left.length === 1 ? "1 active user sees" : `${left.length} active users see`;
  return (
    <Panel title="Limit" action={<Badge tone={access.limited ? "ok" : "warn"}>{access.limited ? "On" : "Off"}</Badge>}>
      <p className="max-w-[75ch]">
        {access.limited ? "Everyone except platform administrators sees only the device groups of their rules. Someone without a rule sees no firewalls."
          : "Everyone with a role sees all firewalls. The rules below have no effect until you switch the limit on."}
      </p>
      {left.length > 0 && <p className="mt-2 max-w-[75ch] text-sm text-muted">{access.limited ? `${people} no firewalls now` : `If you switch it on, ${people} no firewalls`}: {left.slice(0, 8).join(", ")}{left.length > 8 && ` and ${left.length - 8} more`}.</p>}
      {editable && <Button className="mt-4" onClick={() => setAsking(true)}>{access.limited ? "Switch the limit off" : "Switch the limit on"}</Button>}
      {asking && (
        <Dialog title={access.limited ? "Switch the limit off?" : "Switch the limit on?"} onClose={() => setAsking(false)}>
          <div className="space-y-4">
            <p>{access.limited ? "Everyone with a role then sees all firewalls, rules and findings again, at once." : "It takes effect at once, for people who are signed in too."}</p>
            {!access.limited && left.length > 0 && <p className="rounded-md bg-warn-tint px-3 py-2 text-sm">{people.replace(/sees?$/, "")} will see no firewalls until a rule covers {left.length === 1 ? "their" : "one of their"} Entra group{left.length === 1 ? "" : "s"}.</p>}
            <InlineError>{problem}</InlineError>
            <div className="flex gap-2"><Button variant={access.limited ? "danger" : "primary"} busy={busy} onClick={change}>{access.limited ? "Switch the limit off" : "Switch the limit on"}</Button><Button onClick={() => setAsking(false)}>Cancel</Button></div>
          </div>
        </Dialog>
      )}
    </Panel>
  );
}

function RuleDialog({ rule, onClose, onSaved }: { rule: AccessRule | null; onClose: () => void; onSaved: (a: Access) => void }) {
  const toast = useToast();
  const { data: scopes, error } = useSWR<Scope[]>("/scopes");
  const [name, setName] = useState(rule?.name ?? "");
  const [group, setGroup] = useState(rule?.group_id ?? "");
  const [all, setAll] = useState(rule?.all_firewalls ?? false);
  const [chosen, setChosen] = useState(new Set(rule?.scopes.map((s) => s.id)));
  const [busy, setBusy] = useState<string | null>(null);
  const [problem, setProblem] = useState("");
  const act = async (what: string, done: string, call: () => Promise<Access>) => {
    setBusy(what); setProblem("");
    try { onSaved(await call()); toast(done); onClose(); } catch (e) { setProblem(errorText(e)); setBusy(null); }
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const body = { name, group_id: group, all_firewalls: all, scope_ids: all ? [] : [...chosen].filter((id) => scopes?.some((s) => s.id === id)) };
    void act("save", "Access rule saved", () => rule
      ? api(`/access/rules/${rule.id}`, { method: "PUT", version: rule.revision, body }) : api("/access/rules", { method: "POST", body }));
  };
  const tree = scopeTree(scopes ?? []);
  return (
    <Dialog title={rule ? "Edit access rule" : "Add access rule"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <TextField label="Name" value={name} required maxLength={100} hint="For example the team this group stands for" onChange={(e) => setName(e.target.value)} />
        <TextField label="Entra group object ID" value={group} required maxLength={100} pattern="[A-Za-z0-9\-]{3,100}" autoCapitalize="none" spellCheck={false}
          hint="In the Entra admin center: Groups, the group, Object ID. The group must also be assigned to this application." onChange={(e) => setGroup(e.target.value.trim())} />
        <CheckboxField label="All firewalls" hint="Also those added later, and those in no device group" checked={all} onChange={(e) => setAll(e.target.checked)} />
        {!all && (
          <fieldset>
            <legend className="text-sm font-medium">Device groups</legend>
            <p className="mb-2 text-sm text-muted">A group includes everything below it.</p>
            {error ? <ErrorState error={error} /> : (
              <div className="max-h-72 space-y-2 overflow-y-auto rounded-md border border-line p-3">
                {tree.length === 0 && <p className="text-sm text-muted">No device groups yet. Synchronise an integration first.</p>}
                {tree.map(({ scope, depth, above }) => {
                  const included = above.some((a) => chosen.has(a));
                  return (
                    <div key={scope.id} style={{ paddingInlineStart: `${depth * 1.25}rem` }}>
                      <CheckboxField label={scopeLabel(scope)} hint={included ? "Included through the group above" : undefined} disabled={included} checked={included || chosen.has(scope.id)} onChange={(e) => {
                        const next = new Set(chosen);
                        if (e.target.checked) next.add(scope.id); else next.delete(scope.id);
                        setChosen(next);
                      }} />
                    </div>
                  );
                })}
              </div>
            )}
          </fieldset>
        )}
        <InlineError>{problem}</InlineError>
        <div className="flex flex-wrap gap-2 border-t border-line pt-4">
          <Button variant="primary" type="submit" busy={busy === "save"} disabled={!all && chosen.size === 0}>Save access rule</Button>
          {rule && <Button variant="danger" busy={busy === "remove"} onClick={() => act("remove", "Access rule removed", () => api(`/access/rules/${rule.id}`, { method: "DELETE" }))}>Remove access rule</Button>}
        </div>
      </form>
    </Dialog>
  );
}

function Emergency() {
  const { data, error } = useSWR<EmergencyAccounts>("/emergency-accounts");
  if (error) return <Panel title="Emergency accounts"><ErrorState error={error} /></Panel>;
  if (!data) return null;
  return (
    <Panel title="Emergency accounts" action={<Badge tone={data.enabled ? "warn" : "idle"}>{data.enabled ? "Sign-in on" : "Sign-in off"}</Badge>}>
      <p className="max-w-[75ch]">For the day Entra ID is down: a password and a code from an authenticator app. Accounts are created and reset on the server, never here.</p>
      {data.accounts.length === 0 ? <p className="mt-2 text-sm text-muted">There are no emergency accounts. docs/emergency-sign-in.md shows how to create them.</p> : (
        <ul className="mt-3 divide-y divide-line border-t border-line text-sm">
          {data.accounts.map((a) => (
            <li key={a.username} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2">
              <span className="font-mono">{a.username}</span><span>{a.name}</span>
              <span className="text-muted">{a.last_used_at ? `Last used ${dateTime(a.last_used_at)}` : "Never used"}</span>
              {a.locked && <Badge tone="critical">Locked</Badge>}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
