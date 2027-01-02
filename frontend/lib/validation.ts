import type { Tone } from "@/components/ui/badge";
import type { NetworkPath, NetworkStandards, RuleReport, Ticket } from "@/lib/api/client";

export type RuleStatus = RuleReport["status"];
type CheckStatus = RuleReport["checks"][number]["status"];
export const VALIDATION: Record<CheckStatus, [Tone, string]> = {
  pass: ["ok", "Passed"], warning: ["warn", "Warning"], unverified: ["high", "Unable to verify"], fail: ["critical", "Failed"], not_applicable: ["idle", "Not applicable"],
};
export const PATH: Record<NetworkPath["status"], [Tone, string]> = { complete: ["ok", "Found"], none: ["critical", "No path"], unknown: ["high", "Not known"] };
export const ORDER: RuleStatus[] = ["fail", "unverified", "warning", "pass"];

/** What somebody has to look at comes first, and among equals the mandatory checks. */
export function splitChecks(checks: RuleReport["checks"]) {
  const rank = (c: RuleReport["checks"][number]) => ORDER.indexOf(c.status as RuleStatus) * 2 + Number(!c.mandatory);
  const open = checks.filter((c) => c.status !== "pass" && c.status !== "not_applicable").sort((a, b) => rank(a) - rank(b));
  return { open, passed: checks.filter((c) => c.status === "pass"), other: checks.filter((c) => c.status === "not_applicable") };
}

export const countText = (counts: Ticket["validation_counts"]) => ORDER.filter((k) => counts[k]).map((k) => [k, counts[k]!] as const);

/** One sentence about all rules of a ticket. Some good rules never make the ticket good. */
export function verdict(t: Pick<Ticket, "validation_state" | "validation_counts" | "missing" | "problems">): string {
  const n = (k: RuleStatus) => t.validation_counts[k] ?? 0;
  const rules = (k: RuleStatus) => `${n(k)} ${n(k) === 1 ? "rule" : "rules"}`;
  if (t.validation_state === "waiting") return "The rules are checked again. This takes about a minute.";
  if (t.validation_state === "failed") return "The validation broke off because of a fault in the Hub. Start it again. If it happens again, tell an administrator.";
  if (t.validation_state === "none") return "The rules are checked as soon as the ticket has been read.";
  if (n("fail")) return `${rules("fail")} failed. Correct ${n("fail") === 1 ? "it" : "them"} before this ticket can be approved.`;
  if (t.missing.length + t.problems.length) return "The ticket itself has open points, so it cannot pass yet.";
  if (n("unverified")) return `${rules("unverified")} cannot be verified. Something that the Hub does not know has to be added first.`;
  return n("warning") ? `All rules keep the mandatory standards. ${rules("warning")} ${n("warning") === 1 ? "has" : "have"} a warning.` : "All rules keep the network standards.";
}

export const PLACES = { production: "Production", dr: "Disaster recovery", uat: "UAT", test: "Test", development: "Development", lab: "Lab", internet: "Internet" } as const;
export type Place = keyof typeof PLACES;
export type Decision = "allowed" | "review" | "blocked";
export const DECISIONS: Record<Decision, string> = { allowed: "Allowed", review: "Needs a closer look", blocked: "Blocked" };
export type PortLine = { service: string; name: string; decision: "review" | "blocked" };

export const pairKey = (a: string, b: string) => `${a}>${b}`;
export const toPairs = (list: NetworkStandards["environments"]) => Object.fromEntries((list ?? []).map((p) => [pairKey(p.source, p.destination), p.decision])) as Record<string, Decision>;
export const fromPairs = (pairs: Record<string, Decision | "">) => Object.entries(pairs).filter(([, d]) => d).map(([k, decision]) => {
  const [source, destination] = k.split(">") as [Place, Place];
  return { source, destination, decision: decision as Decision };
});

/** A starting point to edit. It is not the standard of any company, and nothing is saved by filling it in. */
export function exampleStandards(): NetworkStandards {
  const places = Object.keys(PLACES) as Place[];
  const live: Place[] = ["production", "dr"];
  const decide = (a: Place, b: Place): Decision => {
    if (a === "internet" && b === "internet") return "blocked";
    if (a === "internet") return b === "production" || b === "dr" ? "review" : "blocked";
    if (b === "internet") return live.includes(a) ? "allowed" : "review";
    return a === b || (live.includes(a) && live.includes(b)) ? "allowed" : live.includes(a) !== live.includes(b) ? "blocked" : "review";
  };
  return {
    environments: places.flatMap((a) => places.map((b) => ({ source: a, destination: b, decision: decide(a, b) }))),
    ports: [
      { service: "tcp/21", name: "FTP", decision: "blocked" }, { service: "tcp/23", name: "Telnet", decision: "blocked" }, { service: "tcp/135-139", name: "NetBIOS", decision: "blocked" },
      { service: "tcp/445", name: "SMB", decision: "review" }, { service: "tcp/22", name: "SSH", decision: "review" }, { service: "tcp/3389", name: "RDP", decision: "review" },
    ],
    other_ports: "allowed", ssl_bypass: "blocked", ssl_bypass_names: [], inspection_internet: "required", inspection_internal: "required",
    permanent_access: "allowed", max_days: 365, justification_length: 20, max_age_hours: 168, resolve_names: false,
  };
}
