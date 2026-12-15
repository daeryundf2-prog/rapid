import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import {
  InstalledProgramsSystemToggle,
  installedProgramsSystemToggleText,
} from "./InstalledProgramsSystemToggle";

afterEach(cleanup);

describe("installedProgramsSystemToggleText", () => {
  it("reads 'N개 숨김 · 보기' while hidden, and the hide action once revealed", () => {
    expect(installedProgramsSystemToggleText(3, true)).toBe("시스템 구성요소 3개 숨김 · 보기");
    expect(installedProgramsSystemToggleText(3, false)).toBe("시스템 구성요소 숨기기");
  });
});

describe("InstalledProgramsSystemToggle", () => {
  it("renders the exact line while hidden and calls onToggle on click", () => {
    let clicked = 0;
    render(<InstalledProgramsSystemToggle hiddenCount={2} isHidden={true} onToggle={() => clicked++} />);
    const button = screen.getByTestId("installed-programs-system-toggle");
    expect(button.textContent).toBe("시스템 구성요소 2개 숨김 · 보기");
    fireEvent.click(button);
    expect(clicked).toBe(1);
  });

  it("reads '숨기기' once revealed", () => {
    render(<InstalledProgramsSystemToggle hiddenCount={2} isHidden={false} onToggle={() => undefined} />);
    expect(screen.getByTestId("installed-programs-system-toggle").textContent).toBe("시스템 구성요소 숨기기");
  });

  it("renders nothing when there is no system component to hide", () => {
    const { container } = render(
      <InstalledProgramsSystemToggle hiddenCount={0} isHidden={true} onToggle={() => undefined} />,
    );
    expect(container.querySelector("button")).toBeNull();
  });
});
