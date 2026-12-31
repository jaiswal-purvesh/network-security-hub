import type { Scope } from "@/lib/api/client";

export type Branch = { scope: Scope; depth: number; above: string[] };

/** Parents before children, in the order they are shown, each with the ids of everything above it. */
export function scopeTree(scopes: Scope[]): Branch[] {
  const known = new Set(scopes.map((s) => s.id));
  const walk = (parent: string | null, above: string[]): Branch[] => scopes
    .filter((s) => (s.parent_id && known.has(s.parent_id) ? s.parent_id : null) === parent && !above.includes(s.id))
    .sort((a, b) => a.name.localeCompare(b.name))
    .flatMap((scope) => [{ scope, depth: above.length, above }, ...walk(scope.id, [...above, scope.id])]);
  return walk(null, []);
}

/** Every firewall calls its virtual system vsys1, so its own name has to be there too. */
export const scopeLabel = (s: { kind: string; name: string; integration_name: string }) => (s.kind === "vsys" ? `${s.integration_name}: ${s.name}` : s.name);
