import { afterEach, expect, it, vi } from "vitest";

import { api, ApiError, type Scope } from "@/lib/api/client";
import { onConfirmationNeeded } from "@/lib/confirm";
import { scopeLabel, scopeTree } from "@/lib/scope-tree";

afterEach(() => vi.unstubAllGlobals());

const refused = () => new Response(JSON.stringify({ code: "mfa_required", detail: "Confirm who you are to continue." }), { status: 403 });
const send = (value: number) => api<{ ok: boolean }>("/settings/x", { method: "PUT", version: 3, body: { value } });

it("repeats the same action once after the identity check", async () => {
  const calls = vi.fn().mockResolvedValueOnce(refused()).mockResolvedValueOnce(new Response('{"ok":true}'));
  vi.stubGlobal("fetch", calls);
  const stop = onConfirmationNeeded(async () => true);
  expect(await send(1)).toEqual({ ok: true });
  expect(calls.mock.calls[1]).toEqual(calls.mock.calls[0]);
  stop();
});

it("does not repeat it when the person cancels, and never loops", async () => {
  const calls = vi.fn(async () => refused());
  vi.stubGlobal("fetch", calls);
  let stop = onConfirmationNeeded(async () => false);
  await expect(send(1)).rejects.toBeInstanceOf(ApiError);
  expect(calls).toHaveBeenCalledTimes(1);
  stop();
  stop = onConfirmationNeeded(async () => true);
  await expect(send(1)).rejects.toMatchObject({ code: "mfa_required" });
  expect(calls).toHaveBeenCalledTimes(3);
  stop();
});

it("asks once for two actions at the same moment", async () => {
  const answers = [refused(), refused(), new Response('{"ok":true}'), new Response('{"ok":true}')];
  vi.stubGlobal("fetch", vi.fn(async () => answers.shift()!));
  const ask = vi.fn(async () => { await new Promise((r) => setTimeout(r, 5)); return true; });
  const stop = onConfirmationNeeded(ask);
  await Promise.all([send(1), send(2)]);
  expect(ask).toHaveBeenCalledTimes(1);
  stop();
});

it("puts device groups below their parent, and survives a missing or circular one", () => {
  const s = (id: string, parent_id: string | null) => ({ id, name: id, parent_id, kind: "device_group", integration_name: "P" }) as Scope;
  const tree = scopeTree([s("b", "a"), s("c", "b"), s("a", null), s("lost", "gone")]);
  expect(tree.map((t) => [t.scope.id, t.depth, t.above])).toEqual([["a", 0, []], ["b", 1, ["a"]], ["c", 2, ["a", "b"]], ["lost", 0, []]]);
  expect(scopeTree([s("x", "y"), s("y", "x")])).toEqual([]);
  expect(scopeLabel({ kind: "vsys", name: "vsys1", integration_name: "GOA" })).toBe("GOA: vsys1");
});
