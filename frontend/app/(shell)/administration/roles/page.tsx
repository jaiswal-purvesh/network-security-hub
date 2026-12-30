"use client";

import { Check } from "lucide-react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { PageHeader, Panel } from "@/components/ui/panel";
import { ErrorState } from "@/components/ui/states";
import type { RoleMatrix } from "@/lib/api/client";

export default function RolesPage() {
  return <Guard permission="user:view"><Roles /></Guard>;
}

function Roles() {
  const { data, error, mutate } = useSWR<RoleMatrix>("/roles");
  return (
    <>
      <PageHeader title="Roles" description="What each built-in role allows. No role can both create and approve a change. Roles are part of the application and cannot be edited here." />
      <Panel flush>
        {error ? <ErrorState error={error} onRetry={() => mutate()} /> : !data ? <p role="status" className="p-4">Loading</p> : (
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Permissions by role">
            <table className="w-full text-sm">
              <caption className="sr-only">Permissions by role</caption>
              <thead className="border-b border-line align-bottom">
                <tr>
                  <th scope="col" className="px-4 py-2.5 text-left font-medium text-muted">Permission</th>
                  {data.roles.map((r) => (
                    <th key={r.code} scope="col" title={r.description} className="px-3 py-2.5 font-medium">
                      {r.name}<span className="block font-normal whitespace-nowrap text-muted">{r.user_count} {r.user_count === 1 ? "user" : "users"}</span>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.permissions.map((p) => (
                  <tr key={p.code}>
                    <th scope="row" className="px-4 py-2 text-left font-normal">{p.description}</th>
                    {data.roles.map((r) => (
                      <td key={r.code} className="px-3 py-2 text-center">
                        {r.permissions.includes(p.code) ? <><Check size={16} aria-hidden className="mx-auto text-petrol" /><span className="sr-only">Yes</span></> : <span className="sr-only">No</span>}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}
