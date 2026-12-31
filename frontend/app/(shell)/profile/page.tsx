"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { PageHeader, Panel } from "@/components/ui/panel";
import { dateTime } from "@/lib/format";
import { signOut, useSession } from "@/lib/session";

export default function ProfilePage() {
  const me = useSession();
  return (
    <>
      <PageHeader title="Your profile and access" action={<Button onClick={signOut}>Sign out</Button>} />
      <div className="max-w-3xl space-y-5">
        <Panel title="Account">
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
            <dt className="text-muted">Name</dt><dd>{me.display_name}</dd>
            <dt className="text-muted">Email</dt><dd className="break-all">{me.email}</dd>
            <dt className="text-muted">Roles</dt><dd className="flex flex-wrap gap-1.5">{me.roles.map((r) => <Badge key={r.code} tone="info">{r.name}</Badge>)}</dd>
            <dt className="text-muted">Firewalls</dt><dd>{!me.limited_to ? "All" : me.limited_to.length ? `Only in ${me.limited_to.join(", ")}, and rules above that reach them` : "None yet. Ask a platform administrator for a device group."}</dd>
            <dt className="text-muted">Session</dt><dd>Ends after {me.idle_minutes} minutes without activity, and at {dateTime(me.session_ends_at)} at the latest</dd>
          </dl>
        </Panel>
        <Panel title="What you can do">
          <ul className="columns-1 gap-8 font-mono text-[0.8125rem] sm:columns-2">{me.permissions.map((p) => <li key={p} className="py-0.5">{p}</li>)}</ul>
        </Panel>
      </div>
    </>
  );
}
