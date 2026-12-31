"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type RoleMatrix, type User, type UserDetail } from "@/lib/api/client";
import { dateTime } from "@/lib/format";
import { useCan, useSession } from "@/lib/session";
import { useDebounced } from "@/lib/use-debounced";
import { usePages } from "@/lib/use-pages";

export default function UsersPage() {
  return <Guard permission="user:view"><Users /></Guard>;
}

function Users() {
  const router = useRouter();
  const open = useSearchParams().get("open");
  const [text, setText] = useState("");
  const [role, setRole] = useState("");
  const [active, setActive] = useState("");
  const { data: matrix } = useSWR<RoleMatrix>("/roles");
  const users = usePages<User>("/users", { q: useDebounced(text.trim()), role, active });
  const show = (id: string | null) => router.replace(id ? `/administration/users?open=${id}` : "/administration/users", { scroll: false });
  return (
    <>
      <PageHeader title="Users" description="People appear here after their first sign-in with Entra ID. Their Entra groups give them roles, and you can add others here." />
      <Panel flush>
        <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-[2fr_1fr_1fr]">
          <TextField label="Name or email" value={text} maxLength={100} onChange={(e) => setText(e.target.value)} />
          <SelectField label="Role" value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="">Any role</option>
            {matrix?.roles.map((r) => <option key={r.code} value={r.code}>{r.name}</option>)}
          </SelectField>
          <SelectField label="Status" value={active} onChange={(e) => setActive(e.target.value)}>
            <option value="">Any status</option><option value="true">Active</option><option value="false">Disabled</option>
          </SelectField>
        </div>
        <DataTable caption="Users" rows={users.rows} rowKey={(u) => u.id} error={users.error} onRetry={() => users.mutate()} pagination={users}
          onOpen={(u) => show(u.id)} empty={<EmptyState title="No user matches these filters" />} columns={[
            { key: "name", header: "Name", cell: (u) => u.display_name },
            { key: "email", header: "Email", cell: (u) => u.email },
            { key: "roles", header: "Roles", cell: (u) => [...new Set(u.roles.map((r) => r.role_name))].join(", ") || "None" },
            { key: "status", header: "Status", cell: (u) => <StatusBadge status={u.is_active ? "active" : "disabled"} /> },
            { key: "last", header: "Last sign-in", className: "whitespace-nowrap", cell: (u) => dateTime(u.last_login_at) },
          ]} />
      </Panel>
      {open && matrix && <UserDialog key={open} id={open} matrix={matrix} onClose={() => show(null)} onChanged={() => users.mutate()} />}
    </>
  );
}

function UserDialog({ id, matrix, onClose, onChanged }: { id: string; matrix: RoleMatrix; onClose: () => void; onChanged: () => void }) {
  const { data: user, error, mutate } = useSWR<UserDetail>(`/users/${id}`);
  return (
    <Dialog title={user?.display_name ?? "User"} onClose={onClose}>
      {error ? <ErrorState error={error} /> : !user ? <p role="status">Loading</p>
        : <UserForm user={user} matrix={matrix} onChanged={async () => { await mutate(); onChanged(); }} />}
    </Dialog>
  );
}

function UserForm({ user, matrix, onChanged }: { user: UserDetail; matrix: RoleMatrix; onChanged: () => Promise<void> }) {
  const me = useSession();
  const toast = useToast();
  const editable = useCan()("user:manage") && me.id !== user.id && !user.is_emergency;
  const fromEntra = new Set(user.roles.filter((r) => r.source === "entra").map((r) => r.role));
  const saved = user.roles.filter((r) => r.source === "manual").map((r) => r.role);
  const [chosen, setChosen] = useState(new Set(saved));
  const [busy, setBusy] = useState<string | null>(null);
  const [problem, setProblem] = useState("");
  const dirty = chosen.size !== saved.length || saved.some((r) => !chosen.has(r));

  const act = async (name: string, done: string, call: () => Promise<unknown>) => {
    setBusy(name); setProblem("");
    try { await call(); await onChanged(); toast(done); } catch (e) { setProblem(errorText(e)); } finally { setBusy(null); }
  };

  return (
    <div className="space-y-5">
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
        <dt className="text-muted">Email</dt><dd className="break-all">{user.email}</dd>
        <dt className="text-muted">Status</dt><dd><StatusBadge status={user.is_active ? "active" : "disabled"} /></dd>
        <dt className="text-muted">Last sign-in</dt><dd>{dateTime(user.last_login_at)}</dd>
        <dt className="text-muted">Active sessions</dt><dd>{user.active_sessions}</dd>
      </dl>
      <fieldset disabled={!editable} className="space-y-3">
        <legend className="mb-2 font-semibold">Roles</legend>
        {matrix.roles.map((r) => (
          <div key={r.code} className="flex items-start justify-between gap-3">
            <CheckboxField label={r.name} hint={r.description} checked={chosen.has(r.code)} onChange={(e) => {
              const next = new Set(chosen);
              if (e.target.checked) next.add(r.code); else next.delete(r.code);
              setChosen(next);
            }} />
            {fromEntra.has(r.code) && <Badge tone="info">From Entra</Badge>}
          </div>
        ))}
      </fieldset>
      <p className="text-sm text-muted">
        {user.is_emergency ? "This is an emergency account. It is managed on the server only." : me.id === user.id ? "You cannot change your own access. Another administrator has to do it."
          : "Tick a role to assign it here. A role from Entra stays until the person leaves the Entra group."}
      </p>
      <InlineError>{problem}</InlineError>
      {editable && (
        <div className="flex flex-wrap gap-2 border-t border-line pt-4">
          <Button variant="primary" disabled={!dirty} busy={busy === "roles"} onClick={() => act("roles", "Roles saved", () => api(`/users/${user.id}/roles`, { method: "PUT", body: { roles: [...chosen] } }))}>Save roles</Button>
          <Button busy={busy === "sessions"} disabled={!user.active_sessions} onClick={() => act("sessions", "Signed out everywhere", () => api(`/users/${user.id}/revoke-sessions`, { method: "POST" }))}>Sign out everywhere</Button>
          <Button variant={user.is_active ? "danger" : "secondary"} busy={busy === "active"} onClick={() => act("active", user.is_active ? "User disabled" : "User enabled", () => api(`/users/${user.id}`, { method: "PATCH", body: { is_active: !user.is_active } }))}>
            {user.is_active ? "Disable user" : "Enable user"}
          </Button>
        </div>
      )}
    </div>
  );
}
