/**
 * 440px 뷰어에서 내용 위에 깔리는 chrome: 레코드 요약(F18) · 함께 볼 것(F19) · 증거 정보 꼬리(U-F8).
 * 값은 하나도 지우지 않되, 중복과 빈 줄은 접어 둔다 — 접힌 것은 키보드로 펼쳐 읽을 수 있어야 한다.
 */

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { PivotStrip } from "./PivotStrip";
import { RECORD_HEAD_MORE, RecordHead, resetRecordHeadFold } from "./RecordHead";
import type { RecordHeadModel } from "./recordHeadModel";
import { EvidenceTail } from "./views/meta/EvidenceTail";

const TARGET: ViewerTarget = {
  runId: "r1",
  ref: { collection: "artifacts", kind: "browser", locator: "artifacts_browser:row:1" },
  sourcePath: "C:/e/History",
} as ViewerTarget;

const MODEL: RecordHeadModel = {
  target: "https://example.test/page",
  time: { label: "마지막 방문 시각", text: "2024-04-01 12:34:56 (UTC)" },
  evidence: "증거 2024-001",
  sourcePath: "C:/e/History",
  locator: ["레코드=3", "바이트=0x1000"],
  open: { kind: "hex", offset: 4096 },
};

function recordRow(fields: Record<string, unknown> = {}): GridRow {
  return {
    rowKey: "artifacts:browser:artifacts_browser:row:1",
    ref: TARGET.ref,
    title: "history",
    sourcePath: "C:/e/History",
    timestamp: null,
    artifactType: "browser_history",
    tags: [],
    reviewStatus: null,
    fields: { details: fields },
  } as unknown as GridRow;
}

beforeEach(() => {
  resetRecordHeadFold();
  window.location.hash = "#/case/r1/explore/artifacts";
  useAppStore.setState({ route: parseHash(window.location.hash) });
});
afterEach(cleanup);

function openLines(head: HTMLElement): string[] {
  const lines = head.querySelector(".record-head-lines") as HTMLElement;
  return Array.from(lines.querySelectorAll("dt")).map((dt) => dt.textContent ?? "");
}

describe("레코드 요약: 요약·시각·출처를 펴 두고 내부 값은 접는다 (F18)", () => {
  it("요약·시각·출처가 순서대로 보이고 증거·원본·위치는 접힘 안에 있다", () => {
    render(<RecordHead model={MODEL} target={TARGET} row={recordRow()} onOpen={() => {}} />);
    const head = screen.getByTestId("record-head");
    expect(openLines(head)).toEqual(["요약", "마지막 방문 시각", "출처"]);
    const fold = screen.getByTestId("record-head-more") as HTMLDetailsElement;
    expect(fold.open).toBe(false);
    expect(fold.querySelector("summary")?.textContent).toContain(RECORD_HEAD_MORE);
    expect(fold.querySelector("summary")?.textContent).toMatch(/4개 숨김/);
    // 접혀 있어도 값은 DOM 에 그대로 있다 (지운 것이 아니라 접은 것).
    expect(Array.from(fold.querySelectorAll("dt")).map((dt) => dt.textContent)).toEqual([
      "증거",
      "원본",
      "위치",
    ]);
  });

  it("요약 줄을 누르면 펼쳐지고, 펼침 상태는 다음 행에서도 유지된다", async () => {
    const view = render(<RecordHead model={MODEL} target={TARGET} row={recordRow()} onOpen={() => {}} />);
    const fold = screen.getByTestId("record-head-more") as HTMLDetailsElement;
    fireEvent.click(fold.querySelector("summary") as HTMLElement);
    expect(fold.open).toBe(true);
    expect(screen.getByTestId("record-head-locator").textContent).toContain("레코드=3");
    // toggle 이벤트는 다음 태스크에 온다 (세션 기억은 그때 갱신된다).
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    view.unmount();
    render(<RecordHead model={MODEL} target={TARGET} row={recordRow()} onOpen={() => {}} />);
    expect((screen.getByTestId("record-head-more") as HTMLDetailsElement).open).toBe(true);
  });

  it("펼친 상태에서는 요약 줄에 '숨김' 문구를 표시하지 않는다 (review #31)", async () => {
    render(<RecordHead model={MODEL} target={TARGET} row={recordRow()} onOpen={() => {}} />);
    const fold = screen.getByTestId("record-head-more") as HTMLDetailsElement;
    const summary = fold.querySelector("summary") as HTMLElement;
    expect(summary.textContent).toBe(`${RECORD_HEAD_MORE} (4개 숨김)`);

    fireEvent.click(summary);
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(fold.open).toBe(true);
    expect(summary.textContent).not.toContain("숨김");
    expect(summary.textContent).toBe(`${RECORD_HEAD_MORE} (접기)`);

    fireEvent.click(summary);
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(fold.open).toBe(false);
    expect(summary.textContent).toBe(`${RECORD_HEAD_MORE} (4개 숨김)`);
  });

  it("인용 복사는 사라지고 원본 위치 열기 하나만 남는다", () => {
    const opened: unknown[] = [];
    render(<RecordHead model={MODEL} target={TARGET} row={recordRow()} onOpen={(o) => opened.push(o)} />);
    expect(screen.queryByRole("button", { name: "인용 복사" })).toBeNull();
    const buttons = screen.getAllByRole("button", { name: "원본 위치 열기" });
    expect(buttons).toHaveLength(1);
    fireEvent.click(buttons[0] as HTMLElement);
    expect(opened).toEqual([{ kind: "hex", offset: 4096 }]);
  });

  it("같은 오프셋을 여는 버튼은 한 화면에 하나뿐이다", () => {
    const row = recordRow({ record_offset: 4096 });
    render(
      <>
        <RecordHead model={MODEL} target={TARGET} row={row} onOpen={() => {}} />
        <EvidenceTail target={TARGET} row={row} onOpenHex={() => {}} />
      </>,
    );
    const openers = screen
      .getAllByRole("button")
      .filter((button) => /원본 위치 열기|0x1000/.test(button.textContent ?? ""));
    expect(openers.map((button) => button.textContent)).toEqual(["원본 위치 열기"]);
    // 오프셋 값 자체는 증거 정보에 그대로 적힌다.
    expect(screen.getByTestId("evidence-info").textContent).toContain("0x1000");
  });
});

describe("함께 볼 것: 한 줄 (F19)", () => {
  it("누를 수 없는 피벗은 칩에서 빠지고 사유는 접힘 안에 모인다", () => {
    render(<PivotStrip row={recordRow()} runId="r1" />);
    const strip = screen.getByTestId("viewer-pivots");
    const chips = Array.from(strip.querySelectorAll("button.viewer-pivot"));
    // 시각도 대상도 없는 행: 같은 원본 파일만 남는다.
    expect(chips.map((chip) => chip.getAttribute("data-pivot"))).toEqual(["same-source"]);
    expect(strip.querySelector('[aria-disabled="true"]')).toBeNull();
    const why = screen.getByTestId("viewer-pivots-none") as HTMLDetailsElement;
    expect(why.open).toBe(false);
    expect(Array.from(why.querySelectorAll("dt")).map((dt) => dt.textContent)).toEqual([
      "타임라인 ±5분",
      "같은 대상",
    ]);
    expect(why.textContent).toContain("이 레코드에 해석할 수 있는 시각이 없습니다.");
  });

  it("건수 자리는 글자 수와 무관하게 유지되고, 전체 라벨은 버튼 이름으로 읽힌다", () => {
    render(<PivotStrip row={recordRow()} runId="r1" />);
    const chip = screen.getByRole("button", { name: /같은 원본 파일/ });
    expect(chip.querySelector(".viewer-pivot-label")?.textContent).toBe("같은 원본");
    // 세는 동안에도 칩 안의 건수 칸은 같은 자리를 차지한다 (문구가 아니라 한 글자).
    expect(chip.querySelector(".viewer-pivot-count")?.textContent).toBe("…");
    expect(chip.getAttribute("aria-label")).toBe("같은 원본 파일 세는 중");
    expect(chip.getAttribute("aria-keyshortcuts")).toBeTruthy();
  });
});

describe("증거 정보 꼬리: 값 있는 줄만 (U-F8)", () => {
  it("값 없는 줄은 기본에서 빠지고, 펼치면 왜 없는지가 그대로 있다", () => {
    render(<EvidenceTail target={TARGET} row={recordRow()} onOpenHex={() => {}} />);
    const block = screen.getByTestId("evidence-info");
    const shown = Array.from(block.querySelector("dl")?.querySelectorAll("dt") ?? []).map(
      (dt) => dt.textContent,
    );
    expect(shown).toEqual(["소스", "증거 번호"]);
    const empty = screen.getByTestId("evidence-info-empty") as HTMLDetailsElement;
    expect(empty.open).toBe(false);
    expect(empty.querySelector("summary")?.textContent).toBe("값 없음 5/7");
    fireEvent.click(empty.querySelector("summary") as HTMLElement);
    expect(empty.open).toBe(true);
    expect(Array.from(empty.querySelectorAll("dt")).map((dt) => dt.textContent)).toEqual([
      "복구 방법",
      "삭제된 출처",
      "위치",
      "파서 버전",
      "원본 행",
    ]);
    expect(empty.textContent).toContain("없음 — 원본 안 오프셋이 기록되지 않았습니다");
  });
});
