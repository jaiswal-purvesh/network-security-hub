import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";

import { PercentChart } from "@/components/ui/percent-chart";

afterEach(cleanup);

it("leaves a gap where a reading is missing and can be read from the keyboard", () => {
  const points = [10, 20, null, 40, 50].map((value, i) => ({ at: i * 1000, value }));
  const { container } = render(<PercentChart title="CPU" points={points} from={0} to={4000} />);
  expect(container.querySelectorAll("polyline")).toHaveLength(2);
  const chart = screen.getByRole("img", { name: "CPU, latest 50%, highest 50%" });
  screen.getByText("50%", { selector: "strong" });
  fireEvent.keyDown(chart, { key: "ArrowLeft" });
  screen.getByText("40%", { selector: "strong" });
});

it("says so when there is nothing to draw", () => {
  render(<PercentChart title="CPU" points={[]} from={0} to={0} />);
  screen.getByText("No readings");
});
