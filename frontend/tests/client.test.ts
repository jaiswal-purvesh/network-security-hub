import { afterEach, expect, it, vi } from "vitest";

import { api, ApiError, errorText } from "@/lib/api/client";
import { timeAgo } from "@/lib/format";

afterEach(() => vi.unstubAllGlobals());
const answer = (status: number, body: unknown) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));

it("sends the header that proves the request is ours, and the version", async () => {
  answer(200, {});
  await api("/settings/x", { method: "PUT", version: 3, body: { value: 1 } });
  const [url, init] = vi.mocked(fetch).mock.calls[0]!;
  expect(url).toBe("/api/v1/settings/x");
  expect(init!.headers).toMatchObject({ "X-Requested-With": "nsh", "If-Match": '"3"' });
});

it("turns a problem answer into a readable error", async () => {
  answer(422, { code: "validation_failed", detail: "Some fields are not valid.", request_id: "r1", errors: [{ field: "name", message: "Too short" }] });
  const error: ApiError = await api("/integrations", { method: "POST", body: {} }).catch((e: ApiError) => e) as ApiError;
  expect(error).toBeInstanceOf(ApiError);
  expect(errorText(error)).toBe("Name: Too short");
  expect(error.requestId).toBe("r1");
});

it("explains a lost connection and a non-JSON answer", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError(); }));
  expect((await api("/me").catch((e: ApiError) => e) as ApiError).code).toBe("offline");
  vi.stubGlobal("fetch", vi.fn(async () => new Response("<html>", { status: 502 })));
  expect((await api("/me").catch((e: ApiError) => e) as ApiError).status).toBe(502);
});

it("describes recent times", () => {
  const now = Date.parse("2026-12-30T12:00:00Z");
  expect(timeAgo("2026-12-30T11:59:50Z", now)).toBe("just now");
  expect(timeAgo("2026-12-30T11:00:00Z", now)).toBe("1 hour ago");
  expect(timeAgo("2026-12-29T12:00:00Z", now)).toBe("yesterday");
});

it("a nested field is shown in plain words", () => {
  const error = new ApiError(422, "validation_failed", "Some fields are not valid.", null, [{ field: "device.management_ip", message: "Value error, this is not an IP address" }]);
  expect(errorText(error)).toBe("Management ip: this is not an IP address");
});
