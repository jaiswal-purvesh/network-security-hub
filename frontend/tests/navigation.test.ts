import { describe, expect, it } from "vitest";

import { flatten, isCurrent, NAVIGATION, visibleNavigation } from "@/lib/navigation";

describe("navigation", () => {
  it("has the fifteen agreed entries in order", () => {
    expect(NAVIGATION.map((i) => i.title)).toEqual([
      "Dashboard", "Firewall Management", "Rule Analysis", "ServiceNow RITMs", "Change Management", "Cloud Security", "Network Inventory",
      "Public Exposure", "Network Topology", "Compliance", "Monitoring", "IPAM", "Application Mapping", "Reports", "Administration",
    ]);
    expect(NAVIGATION[5]!.children!.map((i) => i.title)).toEqual(["AWS", "Azure", "OCI", "GCP"]);
  });
  it("marks every module that is not built as coming soon", () => {
    const built = flatten(NAVIGATION).filter((i) => !i.soon);
    expect(built.filter((i) => i.parent !== "Administration").map((i) => i.href)).toEqual(["/", "/firewalls", "/rule-analysis", "/tickets", "/changes", "/network-inventory"]);
  });
  it("hides administration from someone without any administration right", () => {
    expect(visibleNavigation(["firewall:view"]).map((i) => i.title)).not.toContain("Administration");
    expect(visibleNavigation(["audit:view"]).at(-1)!.children!.map((i) => i.title)).toEqual(["Audit log"]);
  });
  it("matches whole path segments", () => {
    expect(isCurrent("/", "/reports")).toBe(false);
    expect(isCurrent("/ipam", "/ipam-other")).toBe(false);
    expect(isCurrent("/administration", "/administration/users")).toBe(true);
  });
});
