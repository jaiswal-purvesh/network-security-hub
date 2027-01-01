import { describe, expect, it } from "vitest";

import type { TicketRule } from "@/lib/api/client";
import { countRules, pickRules, serviceText } from "@/lib/ticket-rules";

const rule = (number: number, more: Partial<TicketRule> = {}) => ({
  number, code: `RITM0000001-${number}`, entry: "complete", sources: ["10.0.0.1"], destinations: [], fqdns: ["a.example.com"], services: ["tcp/443"],
  related: [], elsewhere: [], original: [], ssl_bypass: false, ...more,
}) as unknown as TicketRule;

describe("network rules of a ticket", () => {
  const rules = [
    rule(1, { sources: ["10.0.0.10"], services: ["tcp/8443"] }), rule(2, { sources: ["10.0.0.9"], entry: "invalid", ssl_bypass: true }),
    rule(3, { sources: [], entry: "incomplete", services: [], original: [{ name: "x", label: "X", value: "Settlement" }] }), rule(4, { related: [{ number: 1, kind: "overlap" }], services: ["udp/53"] }),
  ];
  const numbers = (...args: [string, Parameters<typeof pickRules>[2], Parameters<typeof pickRules>[3]]) => pickRules(rules, ...args).map((r) => r.number);
  it("writes services the way people read them", () => {
    expect(serviceText({ services: ["tcp/443", "tcp/8443", "udp/53"] })).toBe("TCP 443, 8443; UDP 53");
    expect(serviceText({ services: ["icmp"] })).toBe("ICMP");
    expect(serviceText({ services: ["any"] })).toBe("Any");
    expect(serviceText({ services: ["tcp/0-65535"] })).toBe("TCP any port");
  });
  it("counts", () => expect(countRules(rules)).toEqual({ complete: 2, incomplete: 1, invalid: 1, related: 1 }));
  it("sorts addresses and ports as numbers, with empty ones last", () => {
    expect(numbers("", "", "source")).toEqual([4, 2, 1, 3]);
    expect(numbers("", "", "port")).toEqual([4, 2, 1, 3]);
    expect(numbers("", "", "entry")).toEqual([2, 3, 1, 4]);
  });
  it("searches what people wrote, and filters", () => {
    expect(numbers("settlement", "", "number")).toEqual([3]);
    expect(numbers("tcp 8443", "", "number")).toEqual([1]);
    expect(numbers("", "related", "number")).toEqual([4]);
    expect(numbers("", "ssl", "number")).toEqual([2]);
  });
});
