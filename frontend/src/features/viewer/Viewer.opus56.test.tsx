import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { resetAnnouncer } from "../../a11y/announcer";
import { connectViewerToShell } from "../../app/viewerBridge";
import type { GridRow } from "../../contracts/collection";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { makeRef, makeRow } from "../grid/columns/common";
import { clearSessionNotes } from "../grid/sessionNotes";
import { rememberReviewMarks, resetMarkVersions } from "../review/markVersions";
import { getViewerTarget, resetViewerAdapter, setViewerTarget } from "./adapter";
import { clearCaseDbCache } from "./citation";
import { type Handler, installFetch, jsonResponse, metadata, preview, target } from "./testSupport";
import { Viewer } from "./Viewer";

const SHA = "a".repeat(64);
const ZIP = "C:/evidence/a.zip";
let clipboard: string[];

beforeEach(() => {
  resetAnnouncer();
  URL.createObjectURL = vi.fn(() => "blob:mock");
  URL.revokeObjectURL = vi.fn();
  resetViewerAdapter();
  clearCaseDbCache();
  clearSessionNotes();
  resetMarkVersions();
  clipboard = [];
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: vi.fn(async (text: string) => void clipboard.push(text)) },
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function open(body: Record<string, unknown> = {}, extra: Record<string, Handler> = {}) {
  const calls = installFetch({
    "source-preview": () => preview({ preview_type: "text", extension: ".txt", text: "hello", ...body }),
    "source-metadata": (url) =>
      metadata(url.searchParams.get("path") || "", 64, url.searchParams.get("hash") ? SHA : undefined),
    "source-hex-range": () => ({ offset: 0, rows: [], length_returned: 0, size: 64 }),
    ensure: () => ({ database: "D:/case.db", case_id: "c" }),
    "review-batch": () => ({ updated_count: 1, targets: [], marks: [] }),
    ...extra,
  });
  render(
    <>
      <Viewer />
      <LiveRegion />
    </>,
  );
  return calls;
}
const live = () => (screen.getByTestId("live-polite").textContent ?? "").trim();
const loaded = () => waitFor(() => expect(live()).toContain("원본 로드됨"));
const verdict = (id: string) => document.querySelector<HTMLElement>(`[data-status-button="${id}"]`);
const pressed = (id: string) => verdict(id)?.getAttribute("aria-pressed");
function menu(id: string, stage?: string) {
  const trigger = screen.getByRole("button", { name: "더보기" });
  if (trigger.getAttribute("aria-expanded") === "true") fireEvent.click(trigger);
  fireEvent.click(trigger);
  if (stage) fireEvent.click(document.querySelector(`[data-command="${stage}"]`) as HTMLElement);
  return document.querySelector(`[data-command="${id}"]`) as HTMLElement;
}
function fileRow(n: number, over: Partial<GridRow> = {}, fields: Record<string, unknown> = {}): GridRow {
  const locator = `/candidates/${n}`;
  return {
    ...makeRow(
      makeRef("files", locator),
      { title: `f${n}.txt`, sourcePath: `C:/evidence/f${n}.txt` },
      { pointer: locator, ...fields },
    ),
    ...over,
  };
}
const targetOf = (row: GridRow, runId = "run-1") =>
  target({ runId, ref: row.ref, sourcePath: row.sourcePath });

describe("a ZIP member (container hash and facts)", () => {
  const member = {
    path: `${ZIP}::docs/b.txt`,
    container_path: ZIP,
    name: "b.txt",
    size: 5,
    mime_type: "text/plain",
    modified_at: "2024-01-02T09:00:00",
  };
  const show = async () => {
    open(member, {
      "source-metadata": (url) => ({
        ...metadata(ZIP, 9_000_000, url.searchParams.get("hash") ? SHA : undefined),
        mime_type: "application/zip",
      }),
    });
    act(() =>
      setViewerTarget(
        target({ ref: { collection: "files", locator: "source:b" }, sourcePath: member.path }),
        null,
      ),
    );
    await loaded();
  };

  it("cites the ZIP's hash as the container's, never as the member's own", async () => {
    await show();
    fireEvent.click(menu("viewer.cite"));
    await waitFor(() => expect(clipboard).toHaveLength(1));
    expect(clipboard[0]).toContain(`원본=${member.path}; 컨테이너 sha256=${SHA}`);
    fireEvent.click(menu("viewer.hash", "viewer.menu.copy"));
    await waitFor(() => expect(clipboard).toHaveLength(2));
    await waitFor(() => expect(live()).toContain("컨테이너(ZIP)"));
  });

  it("메타 shows the member's own size, type and recorded time", async () => {
    await show();
    fireEvent.click(screen.getByRole("tab", { name: "메타" }));
    const file = await screen.findByRole("region", { name: "파일 정보" });
    expect(file.textContent).toContain("5바이트");
    expect(file.textContent).not.toContain("9,000,000");
    expect(file.textContent).toContain("text/plain");
    // WHY: a ZIP time is a wall clock with no recorded zone, so it is shown as recorded.
    expect(file.textContent).toContain("2024-01-02 09:00:00");
    expect(file.textContent).not.toContain("UTC");
  });
});

describe("verdict buttons", () => {
  it("a refused mark leaves the button unpressed", async () => {
    open({}, { "review-batch": () => jsonResponse({ detail: "refused" }, 400) });
    act(() => setViewerTarget(targetOf(fileRow(1)), fileRow(1)));
    await loaded();
    fireEvent.click(verdict("relevant") as HTMLElement);
    await waitFor(() => expect(live()).toContain("표시 실패"));
    expect(pressed("relevant")).toBe("false");
  });

  it("follows the row once its stored verdict changes (Z, another key)", async () => {
    open();
    const row = fileRow(1);
    act(() => setViewerTarget(targetOf(row), row));
    await loaded();
    fireEvent.click(verdict("relevant") as HTMLElement);
    await waitFor(() => expect(pressed("relevant")).toBe("true"));
    act(() => setViewerTarget(targetOf(row), { ...row, reviewStatus: "relevant" }));
    expect(pressed("relevant")).toBe("true");
    act(() => setViewerTarget(targetOf(row), { ...row, reviewStatus: "excluded" }));
    expect(pressed("excluded")).toBe("true");
    expect(pressed("relevant")).toBe("false");
    act(() => setViewerTarget(targetOf(row), row));
    expect(pressed("excluded")).toBe("false");
    expect(pressed("relevant")).toBe("false");
  });
});

describe("메모", () => {
  const openForm = () => {
    fireEvent.click(menu("viewer.note"));
    return screen.getByRole("textbox", { name: "메모" }) as HTMLTextAreaElement;
  };

  it("opens on the stored note when someone changed it after this session's own save", async () => {
    open();
    const row = fileRow(1, {}, { note: "", markVersion: 0 });
    act(() => setViewerTarget(targetOf(row), row));
    await loaded();
    fireEvent.change(openForm(), { target: { value: "kim: 첫 메모" } });
    fireEvent.click(screen.getByRole("button", { name: "저장" }));
    await waitFor(() => expect(live()).toContain("메모를 저장했습니다"));
    const reload = (version: number, note: string) =>
      act(() => {
        const mark = {
          target_type: "file_record",
          target_id: "1",
          collection: "files",
          kind: "",
          locator: "/candidates/1",
        };
        rememberReviewMarks("run-1", [{ ...mark, version }], false);
        setViewerTarget(targetOf(row), fileRow(1, {}, { note, markVersion: version }));
      });
    reload(1, "kim: 첫 메모");
    reload(2, "lee: 원본 확인함");
    expect(openForm().value).toBe("lee: 원본 확인함");
    fireEvent.click(screen.getByRole("tab", { name: "메타" }));
    expect((await screen.findByTestId("meta-note")).textContent).toBe("lee: 원본 확인함");
  });

  it("Escape keeps a note whose Hangul is still being composed", async () => {
    open();
    act(() => setViewerTarget(targetOf(fileRow(1)), fileRow(1)));
    await loaded();
    const box = openForm();
    fireEvent.change(box, { target: { value: "압수물 확" } });
    fireEvent.keyDown(box, { key: "Escape", isComposing: true, keyCode: 229 });
    expect((screen.queryByRole("textbox", { name: "메모" }) as HTMLTextAreaElement | null)?.value).toBe(
      "압수물 확",
    );
    fireEvent.keyDown(box, { key: "Escape" });
    expect(screen.queryByRole("textbox", { name: "메모" })).toBeNull();
  });

  it("a save that answers late does not close the form opened on the next row", async () => {
    let answer: ((value: Response) => void) | undefined;
    open({}, { "review-batch": () => new Promise<Response>((resolve) => (answer = resolve)) });
    const [a, b] = [fileRow(1), fileRow(2)];
    act(() => setViewerTarget(targetOf(a), a));
    await loaded();
    fireEvent.change(openForm(), { target: { value: "A 메모" } });
    fireEvent.click(screen.getByRole("button", { name: "저장" }));
    await waitFor(() => expect(answer).toBeDefined());
    act(() => setViewerTarget(targetOf(b), b));
    fireEvent.change(openForm(), { target: { value: "B 작성 중" } });
    await act(async () => {
      answer?.(jsonResponse({ updated_count: 1, targets: [], marks: [] }));
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect((screen.queryByRole("textbox", { name: "메모" }) as HTMLTextAreaElement | null)?.value).toBe(
      "B 작성 중",
    );
  });
});

describe("navigation", () => {
  it("증거 정보의 위치 button opens 헥스 at that offset", async () => {
    open();
    const row = fileRow(1, {}, { sourceOffset: 37 });
    act(() => setViewerTarget({ ...targetOf(row), preferredMode: "meta" }, row));
    await loaded();
    fireEvent.click(await screen.findByRole("button", { name: "0x25 (37)" }));
    expect(screen.getByRole("tab", { name: "헥스" }).getAttribute("aria-selected")).toBe("true");
    expect(getViewerTarget()?.highlight).toEqual({ offset: 37, length: 1 });
  });

  it("Alt+← never brings another case's evidence into the open case", async () => {
    window.location.hash = "#/case/run-A/explore/files";
    useAppStore.getState().syncRouteFromLocation(parseHash(window.location.hash));
    open();
    const off = connectViewerToShell();
    try {
      const a = fileRow(1);
      act(() => useAppStore.getState().setViewerTarget(targetOf(a, "run-A"), { row: a }));
      await loaded();
      act(() => useAppStore.getState().navigate(parseHash("#/case/run-B/explore/files")));
      const b = fileRow(2);
      act(() => useAppStore.getState().setViewerTarget(targetOf(b, "run-B"), { row: b }));
      fireEvent.keyDown(screen.getByRole("region", { name: "원본 뷰어" }), {
        key: "ArrowLeft",
        altKey: true,
      });
      expect(getViewerTarget()?.runId).toBe("run-B");
      expect(useAppStore.getState().route.row?.locator).toBe("/candidates/2");
    } finally {
      off();
    }
  });
});
