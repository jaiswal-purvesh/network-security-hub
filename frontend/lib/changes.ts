import type { Change } from "@/lib/api/client";

export const CHANGE_TYPES: Record<string, string> = { add: "Add a new rule", modify: "Change an existing rule", disable: "Disable a rule", remove: "Remove a rule" };
export const TYPE_SHORT: Record<string, string> = { add: "New rule", modify: "Rule change", disable: "Disable rule", remove: "Remove rule" };
export const PRIORITIES: Record<string, string> = { low: "Low", normal: "Normal", high: "High", critical: "Critical" };
export const CHANGE_STATUS: Record<string, string> = {
  draft: "Draft", in_review: "In review", rejected: "Rejected", approved: "Approved", deploying: "Deploying", deployed: "Deployed and verified",
  incomplete: "Needs attention", failed: "Failed, nothing changed", rolling_back: "Rolling back", rolled_back: "Rolled back", cancelled: "Cancelled",
};
export const FIELD: Record<string, string> = {
  name: "Name", rule_type: "Rule type", source_zones: "Source zones", sources: "Sources", destination_zones: "Destination zones", destinations: "Destinations",
  applications: "Applications", services: "Services", action: "Action", security_profile: "Security profile", enabled: "Enabled", description: "Description",
  tags: "Tags", targets: "Only on these firewalls", target_negate: "All but these firewalls", negate_source: "Source negated", negate_destination: "Destination negated", provider_attributes: "Other settings",
};

/** One entry on each line, or separated by commas. */
export const entries = (text: string) => text.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);

/** The value of a date and time field, in the time zone of the browser. */
export function localTime(iso: string): string {
  const d = new Date(iso);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

/** Work in the background is going on, so the page looks more often. */
export const isMoving = (c: Change | undefined) =>
  !!c && (["deploying", "rolling_back"].includes(c.status) || c.deployments.some((d) => ["preparing", "released", "running"].includes(d.status)));

export function show(value: unknown): string {
  if (value === null || value === undefined || value === "") return "None";
  if (Array.isArray(value)) return value.length ? value.map((v) => (v === "any" ? "Any" : String(v))).join(", ") : "None";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") return Object.entries(value).map(([k, v]) => `${k}: ${show(v)}`).join("; ") || "None";
  return String(value);
}
