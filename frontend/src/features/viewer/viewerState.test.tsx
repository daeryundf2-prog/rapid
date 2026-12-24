/** 뷰어 본문: state that must follow the case, the row and the last verdict. */
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { registerCommand as registerShellCommand, resetCommandRegistry } from "../../commands/registry";
import { CLEAR_VERDICT_COMMAND } from "../../commands/review";
import type { GridRow } from "../../contracts/collection";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { makeRow } from "../grid/columns/common";
import { getViewerTarget, resetViewerAdapter, setViewerTarget } from "./adapter";
import { hexRangeHandler, installFetch, jsonResponse, metadata, preview, target } from "./testSupport";
import { Viewer } from "./Viewer";

function go(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

beforeEach(() => {
  resetCommandRegistry();
  resetViewerAdapter();
  go("#/case/run-1/explore/files");
});
afterEach(() => {
  cleanup();
  resetCommandRegistry();
  vi.unstubAllGlobals();
  go("");
});

const files = (locator: string, over: Partial<GridRow> = {}): GridRow =>
  ({
    ...makeRow({ collection: "files", locator }, { title: locator, sourcePath: "C:/evidence/file.bin" }),
    ...over,
  }) as GridRow;

const at = (locator: string, runId = "run-1") => target({ runId, ref: { collection: "files", locator } });

const bin = (extra = {}) =>
  installFetch({
    "source-preview": () => preview({ size: 200_000 }),
    "source-metadata": () => metadata("C:/evidence/file.bin", 200_000),
    "source-hex-range": hexRangeHandler(200_000),
    ...extra,
  });

it("이전 대상 never brings a row of the previous case into this case", async () => {
  bin();
  render(<Viewer />);
  act(() => setViewerTarget(at("/candidates/1"), files("/candidates/1")));
  act(() => setViewerTarget(at("/candidates/2"), files("/candidates/2")));
  const back = () => screen.getByRole("button", { name: "이전 대상 (Alt+←)" });
  expect(back().getAttribute("aria-disabled")).toBeNull();

  act(() => {
    go("#/case/run-2/explore/files");
    setViewerTarget(null);
  });
  expect(back().getAttribute("aria-disabled")).toBe("true");
  act(() => setViewerTarget(at("/candidates/9", "run-2"), files("/candidates/9")));
  expect(back().getAttribute("aria-disabled")).toBe("true");
  fireEvent.click(back());
  expect(getViewerTarget()?.runId).toBe("run-2");
});

it("a verdict button is released once the verdict is undone", async () => {
  bin();
  render(<Viewer />);
  const row = files("/candidates/7");
  const marked = files("/candidates/7", { reviewStatus: "relevant" });
  registerShellCommand({
    id: "review.mark.relevant",
    label: "관련",
    group: "review",
    run: () => setViewerTarget(at("/candidates/7"), marked),
  });
  registerShellCommand({ id: CLEAR_VERDICT_COMMAND, label: "해제", group: "review", run: () => {} });
  act(() => setViewerTarget(at("/candidates/7"), row));
  const button = () => document.querySelector<HTMLElement>('[data-status-button="relevant"]');
  await act(async () => {
    fireEvent.click(button() as HTMLElement);
  });
  await waitFor(() => expect(button()?.getAttribute("aria-pressed")).toBe("true"));
  // Z in the list: the row is 미판정 again.
  act(() => setViewerTarget(at("/candidates/7"), files("/candidates/7")));
  await waitFor(() => expect(button()?.getAttribute("aria-pressed")).toBe("false"));
});

it("원본 위치 열기 returns to the record after the analyst moved away in hex", async () => {
  bin();
  render(<Viewer />);
  const ref = { collection: "artifacts" as const, kind: "eventlog", locator: "/artifacts/3" };
  const row = {
    ...makeRow(ref, { title: "event", sourcePath: "C:/evidence/file.bin" }),
    artifactType: "eventlog-event",
    fields: { details: { evtx_record_offset: 0x10000, evtx_record_size: 64 } },
  } as GridRow;
  act(() => setViewerTarget(target({ ref, preferredMode: "meta" }), row));
  await screen.findByRole("tab", { name: "헥스" });
  fireEvent.click(screen.getByTestId("record-head-open"));
  const box = async () =>
    (await screen.findByRole("textbox", { name: /오프셋으로 이동/ })) as HTMLInputElement;
  expect((await box()).value).toBe("0x00010000");
  fireEvent.change(await box(), { target: { value: "0x10" } });
  fireEvent.click(screen.getByRole("button", { name: "이동" }));
  expect(screen.getByText(/커서 0x00000010/)).toBeTruthy();
  fireEvent.click(screen.getByTestId("record-head-open"));
  await waitFor(() => expect(screen.getByText(/커서 0x00010000/)).toBeTruthy());
});

it("a note being written survives a look at another row", async () => {
  bin();
  render(<Viewer />);
  const openNote = () => {
    fireEvent.click(screen.getByRole("button", { name: "더보기" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /메모…/ }));
    return screen.getByRole("textbox", { name: "메모" }) as HTMLTextAreaElement;
  };
  act(() => setViewerTarget(at("/candidates/7"), files("/candidates/7")));
  fireEvent.change(openNote(), { target: { value: "송금 정황, 확인 필요" } });
  act(() => setViewerTarget(at("/candidates/8"), files("/candidates/8")));
  expect(screen.queryByRole("textbox", { name: "메모" })).toBeNull();
  expect(openNote().value).toBe("");
  act(() => setViewerTarget(at("/candidates/7"), files("/candidates/7")));
  expect(openNote().value).toBe("송금 정황, 확인 필요");
  // 취소 throws the draft away on purpose.
  fireEvent.click(screen.getByRole("button", { name: "취소" }));
  expect(openNote().value).toBe("");
});

function noteTools() {
  const open = () => {
    fireEvent.click(screen.getByRole("button", { name: "더보기" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /메모…/ }));
    return screen.getByRole("textbox", { name: "메모" }) as HTMLTextAreaElement;
  };
  const show = (n: number) => act(() => setViewerTarget(at(`/candidates/${n}`), files(`/candidates/${n}`)));
  return { open, show };
}

it("a restored note draft stays when a letter is typed and taken back", async () => {
  bin();
  render(<Viewer />);
  const { open, show } = noteTools();
  show(17);
  fireEvent.change(open(), { target: { value: "송금 정황" } });
  show(18);
  show(17);
  const box = open();
  fireEvent.change(box, { target: { value: "송금 정황!" } });
  fireEvent.change(box, { target: { value: "송금 정황" } });
  show(18);
  show(17);
  expect(open().value).toBe("송금 정황");
  fireEvent.click(screen.getByRole("button", { name: "취소" }));
});

it("the answer to one row's note leaves the note form of the next row open", async () => {
  let answer = () => {};
  const saved = new Promise<void>((resolve) => {
    answer = resolve;
  });
  bin({
    ensure: () => ({ database: "/d.db", case_id: "c" }),
    "review-batch": async () => {
      await saved;
      return { updated_count: 1, targets: [], marks: [] };
    },
  });
  render(<Viewer />);
  const { open, show } = noteTools();
  show(27);
  fireEvent.change(open(), { target: { value: "A 메모" } });
  fireEvent.click(screen.getByRole("button", { name: "저장" }));
  show(28);
  fireEvent.change(open(), { target: { value: "B 메모" } });
  await act(async () => {
    answer();
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
  expect((screen.getByRole("textbox", { name: "메모" }) as HTMLTextAreaElement).value).toBe("B 메모");
  fireEvent.click(screen.getByRole("button", { name: "취소" }));
  show(27);
  expect(open().value).toBe("A 메모");
});

it("the review state of a row the list has not given is unknown, not 미검토", async () => {
  bin();
  render(<Viewer />);
  act(() => setViewerTarget(at("source:C:/evidence/file.bin"), null));
  fireEvent.click(await screen.findByRole("tab", { name: "메타" }));
  const review = await screen.findByRole("region", { name: "리뷰 상태" });
  expect(review.textContent).not.toContain("미검토");
  act(() => setViewerTarget(at("/candidates/7"), files("/candidates/7")));
  fireEvent.click(screen.getByRole("tab", { name: "메타" }));
  await waitFor(() =>
    expect(screen.getByRole("region", { name: "리뷰 상태" }).textContent).toContain("미검토"),
  );
});

it("a hex block that failed to load can be read again", async () => {
  let failing = true;
  const range = hexRangeHandler(200_000);
  bin({
    "source-hex-range": (url: URL) => (failing ? jsonResponse({ detail: "일시 오류" }, 503) : range(url)),
  });
  render(<Viewer />);
  act(() => setViewerTarget(at("/candidates/7"), files("/candidates/7")));
  fireEvent.click(await screen.findByRole("tab", { name: "헥스" }));
  await waitFor(() => expect(screen.getAllByText("읽기 실패").length).toBeGreaterThan(0));
  failing = false;
  fireEvent.click(screen.getByRole("button", { name: "다시 읽기" }));
  await waitFor(() => expect(screen.queryAllByText("읽기 실패")).toHaveLength(0));
  expect(screen.getByText(/값 0x00/)).toBeTruthy();
});
