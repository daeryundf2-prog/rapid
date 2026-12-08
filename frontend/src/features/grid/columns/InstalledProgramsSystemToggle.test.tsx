import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import {
  InstalledProgramsSystemToggle,
  useInstalledProgramsVisibleRows,
} from "./InstalledProgramsSystemToggle";

afterEach(cleanup);

function row(name: string, isSystemComponent: boolean) {
  return { fields: { details: { name, is_system_component: isSystemComponent } } };
}

describe("useInstalledProgramsVisibleRows (설치 프로그램 뷰: 시스템 구성요소 기본 숨김)", () => {
  it("hides system-component rows by default and counts them", () => {
    const rows = [row("AnyDesk", false), row("Windows SDK", true), row("Windows Update Health Tools", true)];
    const { result } = renderHook(rows);
    expect(result.hiddenCount).toBe(2);
    expect(result.visibleRows.map((r) => r.fields.details?.name)).toEqual(["AnyDesk"]);
  });

  it("shows every row once toggled on", () => {
    const rows = [row("AnyDesk", false), row("Windows SDK", true)];
    const after = renderHook(rows, true);
    expect(after.result.visibleRows).toHaveLength(2);
  });
});

function renderHook(rows: ReturnType<typeof row>[], showSystem = false) {
  let captured: ReturnType<typeof useInstalledProgramsVisibleRows> | undefined;
  function Probe() {
    captured = useInstalledProgramsVisibleRows(rows);
    return <button type="button" data-testid="set-show" onClick={() => captured?.setShowSystem(true)} />;
  }
  render(<Probe />);
  if (showSystem) fireEvent.click(screen.getByTestId("set-show"));
  if (!captured) throw new Error("hook did not run");
  return { result: captured, setShowSystem: captured.setShowSystem };
}

describe("InstalledProgramsSystemToggle", () => {
  it("renders the exact '숨김 · 보기' line while hidden, and toggles on click", () => {
    const onToggle = () => undefined;
    const { rerender } = render(
      <InstalledProgramsSystemToggle hiddenCount={3} showSystem={false} onToggle={onToggle} />,
    );
    expect(screen.getByRole("button").textContent).toBe("시스템 구성요소 3개 숨김 · 보기");

    rerender(<InstalledProgramsSystemToggle hiddenCount={3} showSystem={true} onToggle={onToggle} />);
    expect(screen.getByRole("button").textContent).toBe("시스템 구성요소 3개 숨김");
  });

  it("calls onToggle on click and renders nothing when there is nothing hidden", () => {
    let clicked = 0;
    const { container, rerender } = render(
      <InstalledProgramsSystemToggle hiddenCount={2} showSystem={false} onToggle={() => clicked++} />,
    );
    fireEvent.click(screen.getByRole("button"));
    expect(clicked).toBe(1);

    rerender(<InstalledProgramsSystemToggle hiddenCount={0} showSystem={false} onToggle={() => clicked++} />);
    expect(container.querySelector("button")).toBeNull();
  });
});
