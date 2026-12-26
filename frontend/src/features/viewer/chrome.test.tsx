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
import { RecordHead, resetRecordHeadFold } from "./RecordHead";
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

const HEAD = { model: MODEL, target: TARGET, onOpen: () => {}, onCopyPath: () => {} };
const fold = () => screen.getByTestId("record-head-more") as HTMLDetailsElement;

describe("출처: 내용 아래 한 줄, 누르면 전부 (F18)", () => {
  it("접힌 줄은 출처 경로이고, 요약·시각·전체 경로·증거·위치는 그 안에 있다", () => {
    render(<RecordHead {...HEAD} />);
    expect(fold().open).toBe(false);
    expect(fold().querySelector("summary")?.textContent).toBe("출처C:/e/History");
    expect(Array.from(fold().querySelectorAll("dt")).map((dt) => dt.textContent)).toEqual([
      "요약",
      "마지막 방문 시각",
      "경로",
      "증거",
      "위치",
    ]);
    expect(screen.getByTestId("record-head-source").textContent).toBe("C:/e/History");
    expect(screen.getByTestId("record-head-locator").textContent).toContain("레코드=3");
  });

  it("접힌 채로도 경로를 복사할 수 있다", () => {
    let copied = 0;
    render(<RecordHead {...HEAD} onCopyPath={() => (copied += 1)} />);
    const copy = screen.getByRole("button", { name: "출처 경로 복사" });
    expect(copy.closest("details")).toBeNull();
    fireEvent.click(copy);
    expect(copied).toBe(1);
  });

  it("펼침 상태는 다음 행에서도 유지된다", async () => {
    const view = render(<RecordHead {...HEAD} />);
    const toggled = new Promise((resolve) => fold().addEventListener("toggle", resolve, { once: true }));
    fireEvent.click(fold().querySelector("summary") as HTMLElement);
    await act(async () => {
      await toggled;
    });
    view.unmount();
    render(<RecordHead {...HEAD} />);
    expect(fold().open).toBe(true);
  });

  it("인용 복사는 사라지고 원본 위치 열기 하나만 남는다", () => {
    const opened: unknown[] = [];
    render(<RecordHead {...HEAD} onOpen={(o) => opened.push(o)} />);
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
        <RecordHead {...HEAD} />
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
  it("누를 수 없는 피벗은 칩에서 빠진다", () => {
    render(<PivotStrip row={recordRow()} runId="r1" />);
    const strip = screen.getByTestId("viewer-pivots");
    const chips = Array.from(strip.querySelectorAll("button.viewer-pivot"));
    // 시각도 대상도 없는 행: 같은 원본 파일만 남는다.
    expect(chips.map((chip) => chip.getAttribute("data-pivot"))).toEqual(["same-source"]);
    expect(strip.querySelector('[aria-disabled="true"]')).toBeNull();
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
