import { describe, expect, it } from "vitest";

import type { RuleReport, TicketRule } from "@/lib/api/client";
import { pickRules } from "@/lib/ticket-rules";
import { exampleStandards, fromPairs, splitChecks, toPairs, verdict } from "@/lib/validation";

const ticket = (counts: Parameters<typeof verdict>[0]["validation_counts"], more = {}) => ({ validation_state: "done", validation_counts: counts, missing: [], problems: [], ...more }) as Parameters<typeof verdict>[0];

describe("validation", () => {
  it("never calls a ticket good because some rules are", () => {
    expect(verdict(ticket({ pass: 9, fail: 1 }))).toMatch(/^1 rule failed/);
    expect(verdict(ticket({ pass: 9, unverified: 2 }))).toMatch(/^2 rules cannot be verified/);
    expect(verdict(ticket({ pass: 3 }, { missing: ["End date"] }))).toMatch(/cannot pass yet/);
    expect(verdict(ticket({ pass: 3, warning: 1 }))).toMatch(/1 rule has a warning/);
    expect(verdict(ticket({ pass: 3 }))).toBe("All rules keep the network standards.");
    expect(verdict(ticket({ pass: 3 }, { validation_state: "waiting" }))).toMatch(/checked again/);
    expect(verdict(ticket({ pass: 3 }, { validation_state: "failed" }))).toMatch(/broke off/);
  });
  it("puts what needs work first", () => {
    const check = (code: string, status: string, mandatory = true) => ({ code, status, mandatory }) as RuleReport["checks"][number];
    const found = splitChecks([check("a", "pass"), check("b", "warning"), check("c", "unverified", false), check("d", "unverified"), check("e", "fail"), check("f", "not_applicable")]);
    expect(found.open.map((c) => c.code)).toEqual(["e", "d", "c", "b"]);
    expect([found.passed.length, found.other.length]).toEqual([1, 1]);
  });
  it("sorts and filters rules by their result", () => {
    const rules = (["pass", null, "fail", "unverified"] as const).map((s, i) => ({ number: i + 1, code: "", entry: "complete", sources: [], destinations: [], fqdns: [], services: [], related: [], elsewhere: [], original: [], validation_status: s }) as unknown as TicketRule);
    expect(pickRules(rules, "", "", "validation").map((r) => r.number)).toEqual([3, 4, 1, 2]);
    expect(pickRules(rules, "", "is-unverified", "number").map((r) => r.number)).toEqual([4]);
  });
  it("keeps pairs of environments through the editor", () => {
    const pairs = exampleStandards().environments!;
    expect(pairs).toHaveLength(49);
    expect(fromPairs(toPairs(pairs))).toEqual(pairs);
    expect(fromPairs({ "uat>production": "", "uat>uat": "allowed" })).toEqual([{ source: "uat", destination: "uat", decision: "allowed" }]);
  });
});
