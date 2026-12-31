import { describe, expect, it } from "vitest";

import type { Ticket } from "@/lib/api/client";
import { isMovingTicket, service, toBase64 } from "@/lib/tickets";

describe("tickets", () => {
  it("names the service, and says so when there is none", () => {
    expect(service({ protocol: "TCP", ports: "443" })).toBe("TCP 443");
    expect(service({ protocol: "ICMP", ports: "" })).toBe("ICMP");
    expect(service({ protocol: "", ports: "" })).toBe("Not given");
  });
  it("looks more often while something is on its way", () => {
    const t = (fetch_state: string, ...states: string[]) => ({ fetch_state, comments: states.map((state) => ({ state })) }) as Ticket;
    expect(isMovingTicket(undefined)).toBe(false);
    expect(isMovingTicket(t("ok", "sent"))).toBe(false);
    expect(isMovingTicket(t("waiting"))).toBe(true);
    expect(isMovingTicket(t("ok", "sent", "waiting"))).toBe(true);
  });
  it("sends a file of any size unchanged", async () => {
    const bytes = new Uint8Array(100_001).map((_, i) => i % 256);
    const back = Uint8Array.from(atob(await toBase64(new Blob([bytes]))), (c) => c.charCodeAt(0));
    expect(back).toEqual(bytes);
  });
});
