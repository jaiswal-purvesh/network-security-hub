import { expect, test } from "vitest";

import { connection, every } from "@/lib/format";

test("intervals read like a sentence", () => {
  expect([0, 15, 60, 120, 1440].map(every)).toEqual(["Only by hand", "Every 15 minutes", "Every hour", "Every 2 hours", "Every day"]);
});

test("a firewall that nothing checks is not called disconnected", () => {
  expect([true, false, null].map((connected) => connection({ connected }))).toEqual(["connected", "disconnected", "not_monitored"]);
});
