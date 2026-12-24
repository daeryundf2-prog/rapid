import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { BriefingLine } from "../../api/dashboard";
import { Briefing } from "./Overview";

afterEach(() => {
  cleanup();
});

describe("Briefing", () => {
  it("renders one line per finding with its severity chip and opens the route on click", () => {
    const onOpen = vi.fn();
    const lines: BriefingLine[] = [
      {
        severity: "경고",
        text: "이벤트 로그 삭제(1102/104) 4건",
        route: { collection: "artifacts", kind: "eventlog", flags: ["eventlog.log_cleared"] },
      },
      { severity: "정상", text: "분석 완료 — 오류 없음", route: null },
    ];
    render(<Briefing lines={lines} processLines={0} ready error={null} onOpen={onOpen} />);
    expect(screen.getByText("이벤트 로그 삭제(1102/104) 4건")).toBeTruthy();
    expect(screen.getByText("경고")).toBeTruthy();
    expect(screen.getByText("분석 완료 — 오류 없음")).toBeTruthy();

    fireEvent.click(screen.getByText("이벤트 로그 삭제(1102/104) 4건"));
    expect(onOpen).toHaveBeenCalledWith({
      collection: "artifacts",
      kind: "eventlog",
      flags: ["eventlog.log_cleared"],
    });
  });

  it("does not call onOpen for a line with no route (the 정상 line)", () => {
    const onOpen = vi.fn();
    render(
      <Briefing
        lines={[{ severity: "정상", text: "분석 완료 — 오류 없음", route: null }]}
        processLines={0}
        ready
        error={null}
        onOpen={onOpen}
      />,
    );
    const text = screen.getByText("분석 완료 — 오류 없음");
    expect(text.tagName).not.toBe("BUTTON");
    expect(onOpen).not.toHaveBeenCalled();
  });

  it("states no conclusion when no line is about evidence, and counts the processing lines left out", () => {
    render(<Briefing lines={[]} processLines={2} ready error={null} onOpen={() => {}} />);
    expect(
      screen.getByText(/증거에 관한 브리핑 문장이 없습니다\.\s*처리 상태에 관한 2건은 처리 화면에서 봅니다/),
    ).toBeTruthy();
  });

  it("shows a waiting note instead of the empty sentence while the run is not finished", () => {
    render(<Briefing lines={[]} processLines={0} ready={false} error={null} onOpen={() => {}} />);
    expect(screen.queryByText(/브리핑 문장이 없습니다/)).toBeNull();
    expect(screen.getByText("처리가 끝나면 브리핑이 표시됩니다.")).toBeTruthy();
  });
});
