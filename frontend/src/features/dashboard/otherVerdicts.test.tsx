import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { OtherVerdictsNote } from "./OtherVerdictsNote";

afterEach(cleanup);

it("says which verdicts are left out and why, and nothing when there are none", () => {
  const { container, rerender } = render(<OtherVerdictsNote cases={[]} />);
  expect(container.childElementCount).toBe(0);
  rerender(
    <OtherVerdictsNote
      cases={[
        { case_id: "run-other", marks: 3, notes: 1, same_run: false },
        { case_id: "run-0123456789ab", marks: 1, notes: 0, same_run: true },
      ]}
    />,
  );
  const [unproven, elsewhere] = screen.getAllByRole("listitem");
  expect(unproven?.textContent).toMatch(/판정 3건, 메모 1건.*run-other.*확인할 수 없으니/);
  expect(elsewhere?.textContent).toMatch(/run-0123456789ab.*다른 위치에서 불러와/);
});
