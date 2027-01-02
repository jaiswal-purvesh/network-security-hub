import type { TicketRule } from "@/lib/api/client";

export type RuleFilter = "" | TicketRule["entry"] | "related" | "ssl" | `is-${"pass" | "warning" | "unverified" | "fail"}`;
export type RuleSort = "number" | "source" | "destination" | "port" | "entry" | "validation";

/** tcp/443, tcp/8443, udp/53 becomes TCP 443, 8443; UDP 53. */
export function serviceText(r: Pick<TicketRule, "services">): string {
  const by = new Map<string, string[]>();
  for (const s of r.services) {
    const [protocol, port] = s.split("/");
    by.set(protocol!, [...(by.get(protocol!) ?? []), ...(port ? [port === "0-65535" ? "any port" : port] : [])]);
  }
  return [...by].map(([p, ports]) => `${p === "any" ? "Any" : p.toUpperCase()}${ports.length ? ` ${ports.join(", ")}` : ""}`).join("; ");
}

const isRelated = (r: TicketRule) => r.related.length + r.elsewhere.length > 0;

export function countRules(rules: TicketRule[]) {
  const n = (entry: TicketRule["entry"]) => rules.filter((r) => r.entry === entry).length;
  return { complete: n("complete"), incomplete: n("incomplete"), invalid: n("invalid"), related: rules.filter(isRelated).length };
}

const RESULT = { fail: 0, unverified: 1, warning: 2, pass: 3 };
const RANK = { invalid: 0, incomplete: 1, complete: 2 };
// Numbers inside the text count as numbers, so 10.0.0.9 comes before 10.0.0.10.
const compare = (a: string, b: string) => (a && b ? a.localeCompare(b, "en", { numeric: true }) : Number(!a) - Number(!b));
const port = (r: TicketRule) => (r.services[0] ?? "").split("/").at(-1)!;
const destination = (r: TicketRule) => r.fqdns[0] ?? r.destinations[0] ?? "";

export function pickRules(rules: TicketRule[], text: string, filter: RuleFilter, sort: RuleSort): TicketRule[] {
  const words = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (r: TicketRule) => {
    if (filter === "related" ? !isRelated(r) : filter === "ssl" ? !r.ssl_bypass : filter.startsWith("is-") ? filter !== `is-${r.validation_status}` : filter && r.entry !== filter) return false;
    const all = [r.code, `rule ${r.number}`, ...r.sources, ...r.destinations, ...r.fqdns, ...r.services, serviceText(r), ...r.original.map((c) => c.value)].join(" ").toLowerCase();
    return words.every((w) => all.includes(w));
  };
  const order: Record<RuleSort, (a: TicketRule, b: TicketRule) => number> = {
    number: () => 0, source: (a, b) => compare(a.sources[0] ?? "", b.sources[0] ?? ""), destination: (a, b) => compare(destination(a), destination(b)),
    port: (a, b) => compare(port(a), port(b)), entry: (a, b) => RANK[a.entry] - RANK[b.entry],
    validation: (a, b) => (a.validation_status ? RESULT[a.validation_status] : 4) - (b.validation_status ? RESULT[b.validation_status] : 4),
  };
  return rules.filter(matches).sort((a, b) => order[sort](a, b) || a.number - b.number);
}
