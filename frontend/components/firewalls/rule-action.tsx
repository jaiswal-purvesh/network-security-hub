import { Badge } from "@/components/ui/badge";
import type { Rule } from "@/lib/api/client";

export function RuleAction({ rule }: { rule: Pick<Rule, "kind" | "action"> }) {
  if (rule.kind === "nat") return <Badge tone="info">NAT</Badge>;
  return <Badge tone={rule.action === "allow" ? "ok" : "critical"}>{rule.action === "allow" ? "Allow" : rule.action === "deny" ? "Deny" : rule.action}</Badge>;
}
