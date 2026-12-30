import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";

import { DataTable } from "@/components/ui/data-table";
import { ApiError } from "@/lib/api/client";

afterEach(cleanup);
const base = { caption: "Things", columns: [{ key: "n", header: "Name", cell: (r: { n: string }) => r.n }], rowKey: (r: { n: string }) => r.n, empty: <p>Nothing here</p> };

it("shows loading, empty and error states", () => {
  const { rerender } = render(<DataTable {...base} rows={undefined} />);
  expect(screen.getByRole("status").textContent).toBe("Loading");
  rerender(<DataTable {...base} rows={[]} />);
  screen.getByText("Nothing here");
  rerender(<DataTable {...base} rows={undefined} error={new ApiError(500, "x", "It broke", "req-1")} />);
  expect(screen.getByRole("alert").textContent).toContain("req-1");
});

it("opens a row and moves between pages from the keyboard", async () => {
  const open = vi.fn(), next = vi.fn();
  render(<DataTable {...base} rows={[{ n: "one" }]} onOpen={open} pagination={{ page: 1, next }} />);
  screen.getByRole("button", { name: "one" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(open).toHaveBeenCalledWith({ n: "one" });
  await userEvent.click(screen.getByRole("button", { name: "Older" }));
  expect(next).toHaveBeenCalled();
  expect((screen.getByRole("button", { name: "Newer" }) as HTMLButtonElement).disabled).toBe(true);
});
