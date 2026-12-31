import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";

import { CountChart, niceMax } from "@/components/ui/count-chart";

it("ends the axis on a readable number that holds every value", () => {
  expect([0, 3, 7, 34, 99, 101, 4100].map(niceMax)).toEqual([4, 4, 10, 40, 100, 200, 5000]);
});

it("shows the latest day and copes with no data", () => {
  render(<CountChart title="Critical" kind="line" points={[{ day: "2026-12-30", value: 4 }, { day: "2026-12-31", value: 3 }]} />);
  expect(screen.getByRole("img", { name: "Critical: 2 days, latest 3" })).toBeTruthy();
  render(<CountChart title="Empty" kind="bar" points={[]} />);
  expect(screen.getByText("No data yet")).toBeTruthy();
});
