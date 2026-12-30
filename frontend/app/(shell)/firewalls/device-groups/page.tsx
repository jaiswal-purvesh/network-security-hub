"use client";

import Link from "next/link";
import useSWR from "swr";

import { FirewallTabs } from "@/components/firewalls/tabs";
import { StatusBadge } from "@/components/ui/badge";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { Scope } from "@/lib/api/client";
import { useCan } from "@/lib/session";

export default function DeviceGroupsPage() {
  const { data, error, mutate } = useSWR<Scope[]>("/scopes");
  const can = useCan();
  const systems = Map.groupBy(data ?? [], (s) => s.integration_id);
  return (
    <>
      <PageHeader title="Firewall Management" description="Device groups as they are nested in Panorama. A group inherits the rules of the groups above it." />
      <FirewallTabs />
      {error && !data ? <ErrorState error={error} onRetry={() => mutate()} /> : !data ? <p role="status" className="text-muted">Loading</p>
        : data.length === 0 ? <Panel><EmptyState title="No device groups yet">They appear after the first synchronisation.</EmptyState></Panel> : (
          <div className="max-w-3xl space-y-5">
            {[...systems].map(([id, scopes]) => (
              <Panel key={id} title={scopes[0]!.integration_name} action={scopes[0]!.data_origin !== "live" && <StatusBadge status={scopes[0]!.data_origin} />}>
                <Branch scopes={scopes} parent={null} can={can} />
              </Panel>
            ))}
          </div>
        )}
    </>
  );
}

function Branch({ scopes, parent, can }: { scopes: Scope[]; parent: string | null; can: (p: string) => boolean }) {
  const here = scopes.filter((s) => s.parent_id === parent);
  if (!here.length) return null;
  return (
    <ul className={parent ? "ml-2 border-l border-line pl-5" : undefined}>
      {here.map((s) => (
        <li key={s.id}>
          <div className="flex items-baseline justify-between gap-4 py-1.5">
            <span className="font-medium">{s.name}{s.kind === "shared" && <span className="font-normal text-muted"> (above all groups)</span>}{s.kind === "vsys" && <span className="font-normal text-muted"> (virtual system)</span>}</span>
            <span className="flex gap-5">
            {can("policy:view") && <Link href={`/firewalls/rules?scope=${s.id}`} className="text-sm text-petrol hover:underline">Rules</Link>}
            {s.firewall_count
              ? <Link href={`/firewalls?scope=${s.id}`} className="text-sm text-petrol hover:underline">{s.firewall_count} {s.firewall_count === 1 ? "firewall" : "firewalls"}</Link>
              : <span className="text-sm text-muted">No firewalls directly in it</span>}
            </span>
          </div>
          <Branch scopes={scopes} parent={s.id} can={can} />
        </li>
      ))}
    </ul>
  );
}
