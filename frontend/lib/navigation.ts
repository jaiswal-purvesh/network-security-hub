import {
  Activity, BadgeCheck, Boxes, ChartNoAxesColumn, CloudCog, FileChartColumn, Flame, GitPullRequestArrow, Globe,
  LayoutDashboard, ListFilter, Network, Server, Settings, Waypoints, type LucideIcon,
} from "lucide-react";

export type NavItem = {
  title: string;
  href: string;
  icon?: LucideIcon;
  /** Set for a module that is not built yet: the phase that delivers it and what it will do. */
  soon?: { phase: number; will: string[] };
  /** The user needs at least one of these to see the item. */
  anyOf?: string[];
  children?: NavItem[];
};

const cloud = (name: string, slug: string, objects: string): NavItem => ({
  title: name, href: `/cloud-security/${slug}`,
  soon: { phase: 8, will: [`Inventory of ${objects}`, "Checks for risky and unused rules", "Public endpoints and who owns them"] },
});

export const NAVIGATION: NavItem[] = [
  { title: "Dashboard", href: "/", icon: LayoutDashboard },
  { title: "Firewall Management", href: "/firewalls", icon: Flame, soon: { phase: 3, will: [
    "Firewalls discovered from Panorama, or added as standalone devices", "Device groups, health and high-availability state",
    "Security rules, NAT rules, objects and configuration backups (Phase 4)"] } },
  { title: "Rule Analysis", href: "/rule-analysis", icon: ListFilter, soon: { phase: 5, will: [
    "Hit counts and rules that no traffic has matched", "Risk checks with severity and evidence", "Risk exceptions with an approver and an end date"] } },
  { title: "Change Management", href: "/changes", icon: GitPullRequestArrow, soon: { phase: 6, will: [
    "Change requests linked to a ticket", "A reviewable plan, approved by a second person", "A record of what was implemented"] } },
  { title: "Cloud Security", href: "/cloud-security", icon: CloudCog, children: [
    cloud("AWS", "aws", "accounts, VPCs, security groups and network ACLs"),
    cloud("Azure", "azure", "subscriptions, virtual networks and network security groups"),
    cloud("OCI", "oci", "compartments, VCNs, security lists and network security groups"),
    cloud("GCP", "gcp", "projects, VPC networks and firewall rules")] },
  { title: "Network Inventory", href: "/network-inventory", icon: Server, soon: { phase: 8, will: [
    "Networks and subnets from every connected system", "The system each record came from, and when it was last seen"] } },
  { title: "Public Exposure", href: "/public-exposure", icon: Globe, soon: { phase: 8, will: [
    "Every address reachable from the internet", "The rule or NAT entry that exposes it", "Akamai coverage of public hostnames"] } },
  { title: "Network Topology", href: "/topology", icon: Waypoints, soon: { phase: 9, will: [
    "A map of sites, clouds and the links between them", "The firewalls on the path between two addresses"] } },
  { title: "Compliance", href: "/compliance", icon: BadgeCheck, soon: { phase: 10, will: [
    "Rules checked against agreed standards", "Findings tracked until fixed or accepted"] } },
  { title: "Monitoring", href: "/monitoring", icon: Activity, soon: { phase: 10, will: [
    "Alerts for firewalls and integrations", "Maintenance windows that keep planned work quiet"] } },
  { title: "IPAM", href: "/ipam", icon: Network, soon: { phase: 9, will: [
    "Address ranges and how full they are", "Overlapping ranges across clouds and datacenters"] } },
  { title: "Application Mapping", href: "/application-mapping", icon: Boxes, soon: { phase: 9, will: [
    "Which applications depend on which rules", "What a rule change would affect"] } },
  { title: "Reports", href: "/reports", icon: FileChartColumn, soon: { phase: 10, will: [
    "Scheduled reports for each module", "Excel, CSV and PDF files"] } },
  { title: "Administration", href: "/administration", icon: Settings, children: [
    { title: "Integrations", href: "/administration/integrations", anyOf: ["integration:view"] },
    { title: "Users", href: "/administration/users", anyOf: ["user:view"] },
    { title: "Roles", href: "/administration/roles", anyOf: ["user:view"] },
    { title: "Background jobs", href: "/administration/jobs", anyOf: ["job:view"] },
    { title: "Audit log", href: "/administration/audit", anyOf: ["audit:view"] },
    { title: "Settings", href: "/administration/settings", anyOf: ["settings:view"] },
  ] },
];

export const FALLBACK_ICON = ChartNoAxesColumn;

/** What this user sees. A group disappears when nothing in it is left. */
export function visibleNavigation(permissions: readonly string[]): NavItem[] {
  const may = (i: NavItem) => !i.anyOf || i.anyOf.some((p) => permissions.includes(p));
  return NAVIGATION.flatMap((item) => {
    if (!may(item)) return [];
    if (!item.children) return [item];
    const children = item.children.filter(may);
    return children.length ? [{ ...item, children }] : [];
  });
}

export function flatten(items: NavItem[]): (NavItem & { parent?: string })[] {
  return items.flatMap((i) => (i.children ? i.children.map((c) => ({ ...c, parent: i.title })) : [i]));
}

export function isCurrent(href: string, path: string): boolean {
  return href === "/" ? path === "/" : path === href || path.startsWith(`${href}/`);
}
