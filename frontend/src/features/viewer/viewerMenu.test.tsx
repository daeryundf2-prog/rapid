import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { resetAnnouncer } from "../../a11y/announcer";
import type { ReviewMapMark } from "../../api/caseDb";
import { connectViewerToShell } from "../../app/viewerBridge";
import { getCommand, registerCommands, resetCommandRegistry } from "../../commands/registry";
import { reviewCommands } from "../../commands/review";
import { resetAppStore, useAppStore } from "../../state/store";
import { makeRef, makeRow } from "../grid/columns/common";
import { resetCaseDbHandles } from "../grid/reviewActions";
import { NOTE_PANEL_COMMAND, TAG_MANAGER_COMMAND } from "../review/commands";
import { PROPAGATE_COMMAND } from "../review/gridTools";
import { listRow } from "../review/listedRow.testSupport";
import { rememberReviewMarks, resetMarkVersions } from "../review/markVersions";
import { resetRowSources } from "../review/rowSource";
import { resetViewerAdapter, setViewerTarget } from "./adapter";
import { installFetch, metadata, preview, target } from "./testSupport";
import { Viewer } from "./Viewer";

beforeEach(() => {
  resetAnnouncer();
  URL.createObjectURL = vi.fn(() => "blob:mock");
  URL.revokeObjectURL = vi.fn();
  resetViewerAdapter();
  resetCaseDbHandles();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderViewer() {
  render(
    <>
      <Viewer />
      <LiveRegion />
    </>,
  );
}

async function showText() {
  installFetch({
    "source-preview": () => preview({ preview_type: "text", text: "hello" }),
    "source-metadata": (url) => metadata(url.searchParams.get("path") || "", 64),
    "source-hex-range": () => ({ offset: 0, rows: [], length_returned: 0, size: 64 }),
  });
  renderViewer();
  act(() => setViewerTarget(target({ sourcePath: "C:\\evidence\\Users\\alice\\notes.txt" })));
  await waitFor(() => expect(screen.getByTestId("live-polite").textContent).toContain("원본 로드됨"));
}

/** `data-command` of every entry of the open menu level (machine-readable, not the wording). */
const commandsOf = (menu: HTMLElement) =>
  [...menu.querySelectorAll<HTMLElement>("[data-command]")].map((item) => item.dataset.command);

describe("viewer header (review #6)", () => {
  beforeEach(() => {
    registerCommands(reviewCommands(null));
  });
  afterEach(resetCommandRegistry);

  it("one ⋯ menu: the judging flow on the first level, the rest one level in", async () => {
    await showText();
    const header = screen.getByRole("region", { name: "원본 뷰어" });
    const triggers = within(header)
      .getAllByRole("button")
      .filter((b) => b.getAttribute("aria-haspopup") === "menu");
    expect(triggers).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "더보기" }));
    const root = screen.getByRole("menu", { name: "더보기" });
    // What an examiner does on nearly every row stays one click away; 복사 · 피벗 · 고급 group
    // the rest (console complexity review: 20 entries on one level). 인용 복사 stays one click:
    // citing the row is part of recording evidence, not a rare copy.
    expect(commandsOf(root)).toEqual([
      "review.mark.include-in-report",
      "viewer.note",
      "viewer.cite",
      "navigate.rows-for-source",
      "viewer.menu.copy",
      "viewer.menu.pivot",
      "viewer.menu.advanced",
    ]);
    expect([...root.querySelectorAll(".menu-heading")].map((h) => h.textContent)).toEqual(["리뷰", "원본"]);
    expect(within(header).getAllByRole("button", { name: "원본 받기" })).toHaveLength(1);
    expect(getCommand("viewer.open-original")?.label).toBe("원본 받기");
    // Every item keeps the 16px lead slot, so 메모… lines up with the status-dot items.
    for (const item of root.querySelectorAll("[role^=menuitem]"))
      expect(item.querySelector(".menu-item-lead")).not.toBeNull();
  });

  it("keeps every copy, pivot and review tool one level in, each with a 뒤로 entry", async () => {
    await showText();
    const open = (stage?: string) => {
      const trigger = screen.getByRole("button", { name: "더보기" });
      if (trigger.getAttribute("aria-expanded") === "true") fireEvent.click(trigger);
      fireEvent.click(trigger);
      if (stage) fireEvent.click(screen.getByRole("menuitem", { name: new RegExp(`${stage}…`) }));
      return screen.getByRole("menu", { name: "더보기" });
    };
    // 복사: the other copies of the old flat list (인용 복사 is on the first level).
    expect(commandsOf(open("복사"))).toEqual([
      "viewer.menu.back",
      "viewer.hash",
      "viewer.copy-path",
      "viewer.copyRecordJson",
    ]);
    // 피벗: the nine record pivots (viewer redesign §5).
    const pivots = commandsOf(open("피벗")).slice(1);
    expect(pivots).toHaveLength(9);
    expect(pivots.every((id) => id?.startsWith("viewer.pivot."))).toBe(true);
    // 고급: review tools and 같은 해시 행에 전파 (AXIOM E3).
    const advanced = open("고급");
    expect(commandsOf(advanced)).toEqual([
      "viewer.menu.back",
      NOTE_PANEL_COMMAND,
      TAG_MANAGER_COMMAND,
      PROPAGATE_COMMAND,
    ]);
    expect([...advanced.querySelectorAll(".menu-heading")].map((h) => h.textContent)).toEqual([
      "고급",
      "리뷰 도구",
      "같은 해시 행에 전파",
    ]);
    // 뒤로 returns to the first level.
    fireEvent.click(within(advanced).getByRole("menuitem", { name: "뒤로" }));
    expect(commandsOf(screen.getByRole("menu", { name: "더보기" }))).toContain("viewer.note");
  });

  it("reaches the copies behind 복사… from the palette too (no dead end)", async () => {
    await showText();
    for (const id of ["viewer.hash", "viewer.copy-path", "viewer.cite", "viewer.copyRecordJson"]) {
      expect(getCommand(id), id).toBeDefined();
    }
  });

  it("shows one set of verdict buttons and the path under the content", async () => {
    await showText();
    const verdicts = Array.from(
      document.querySelectorAll<HTMLElement>(".viewer-actions [data-status-button]"),
    );
    expect(verdicts.map((b) => b.dataset.statusButton)).toEqual([
      "relevant",
      "needs-review",
      "excluded",
      "bookmark",
    ]);
    expect(verdicts.every((b) => b.getAttribute("aria-pressed") === "false")).toBe(true);
    const path = document.querySelector(".viewer-foot .viewer-path") as HTMLElement;
    expect(path.textContent).toBe("C:\\evidence\\Users\\alice\\notes.txt");
  });
});

describe("viewer review toggles", () => {
  it("shows the verdict of the row in the list, also after another verdict, and clears only what it has", async () => {
    const calls = installFetch({
      "source-preview": () => preview({ preview_type: "text", text: "hello" }),
      "source-metadata": (url) => metadata(url.searchParams.get("path") || "", 64),
      ensure: () => ({ database: "D:/case.db", case_id: "c" }),
      "review-batch": () => ({ updated_count: 1, targets: [], marks: [] }),
    });
    registerCommands(reviewCommands(null));
    const off = connectViewerToShell();
    resetAppStore({ route: { runId: "run-1", collection: "files" } });
    try {
      renderViewer();
      const ref = target().ref;
      act(
        () =>
          void listRow(
            makeRow(ref, { title: "notes.txt", reviewStatus: "relevant" }, { includeInReport: true }),
            "run-1",
          ),
      );
      const button = (status: string) =>
        document.querySelector(`[data-status-button="${status}"]`) as HTMLElement;
      const report = () => {
        const trigger = screen.getByRole("button", { name: "더보기" });
        if (trigger.getAttribute("aria-expanded") !== "true") fireEvent.click(trigger);
        return document.querySelector('[data-command="review.mark.include-in-report"]') as HTMLElement;
      };
      const stored = () =>
        calls
          .filter((c) => c.url.pathname.endsWith("review-batch"))
          .map((c) => JSON.parse(String(c.init?.body)));
      expect(button("relevant").getAttribute("aria-pressed")).toBe("true");
      expect(report().getAttribute("aria-checked")).toBe("true");
      fireEvent.click(button("excluded"));
      await waitFor(() => expect(button("excluded").getAttribute("aria-pressed")).toBe("true"));
      expect(button("relevant").getAttribute("aria-pressed")).toBe("false");
      expect(report().getAttribute("aria-checked")).toBe("false");
      // WHY: evidence judged 제외 and then 관련 있음 is relevant; the button took the verdict away instead.
      fireEvent.click(button("relevant"));
      await waitFor(() => expect(stored()).toHaveLength(2));
      expect(stored()[1]).toMatchObject({ status: "relevant" });
      expect(button("relevant").getAttribute("aria-pressed")).toBe("true");
      fireEvent.click(report());
      await waitFor(() => expect(stored()).toHaveLength(3));
      expect(stored()[2]).toMatchObject({ include_in_report: true });
      fireEvent.click(report());
      await waitFor(() => expect(stored()).toHaveLength(4));
      expect(stored()[3]).toMatchObject({ include_in_report: false });
    } finally {
      off();
      cleanup();
      resetRowSources();
      resetCommandRegistry();
    }
  });
});

describe("viewer 메모 form (review P1-1)", () => {
  const mark = (version: number, note: string): ReviewMapMark => ({
    citation_id: "c",
    target_type: "file_record",
    target_id: "7",
    status: "relevant",
    tags: [],
    note,
    include_in_report: false,
    updated_at: "2026-11-28T01:00:00+00:00",
    version,
    collection: "files",
    kind: "",
    locator: "/candidates/7",
  });

  it("opens on the row's note and expects the version it showed, even after a review-map reload", async () => {
    resetMarkVersions();
    const calls = installFetch({
      "source-preview": () => preview({ preview_type: "text", text: "hello" }),
      "source-metadata": (url) => metadata(url.searchParams.get("path") || "", 64),
      "source-hex-range": () => ({ offset: 0, rows: [], length_returned: 0, size: 64 }),
      ensure: () => ({ database: "D:/case.db", case_id: "c" }),
      "review-batch": () => ({ updated_count: 1, targets: [], marks: [] }),
    });
    renderViewer();
    rememberReviewMarks("run-1", [mark(1, "kim: 처음 메모")], false);
    const row = makeRow(
      makeRef("files", "/candidates/7"),
      { title: "notes.txt", sourcePath: "C:/evidence/notes.txt", reviewStatus: "relevant" },
      { pointer: "/candidates/7", note: "kim: 처음 메모", markVersion: 1 },
    );
    act(() => setViewerTarget(target(), row));
    await waitFor(() => expect(screen.getByTestId("live-polite").textContent).toContain("원본 로드됨"));
    fireEvent.click(screen.getByRole("button", { name: "더보기" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /메모…/ }));
    const box = screen.getByRole("textbox", { name: "메모" }) as HTMLTextAreaElement;
    expect(box.value).toBe("kim: 처음 메모");
    // lee saves a note meanwhile; the tab regains focus and the review map reloads.
    act(() => rememberReviewMarks("run-1", [mark(2, "lee: 원본 확인함")], false));
    fireEvent.change(box, { target: { value: "kim: 관련 없음" } });
    fireEvent.click(screen.getByRole("button", { name: "저장" }));
    await waitFor(() => expect(calls.some((c) => c.url.pathname.endsWith("review-batch"))).toBe(true));
    const post = calls.find((c) => c.url.pathname.endsWith("review-batch"));
    expect(JSON.parse(String(post?.init?.body)).targets).toEqual([
      { collection: "files", locator: "/candidates/7", expected_version: 1 },
    ]);
  });

  it("keeps what was typed when another row is opened, until it is saved or cancelled", async () => {
    installFetch({
      "source-preview": () => preview({ preview_type: "text", text: "hello" }),
      "source-metadata": (url) => metadata(url.searchParams.get("path") || "", 64),
      "source-hex-range": () => ({ offset: 0, rows: [], length_returned: 0, size: 64 }),
    });
    renderViewer();
    const open = (pointer: string) =>
      act(() => {
        const at = target({ ref: makeRef("files", pointer) });
        setViewerTarget(
          at,
          makeRow(at.ref, { title: "a.txt", sourcePath: "C:/evidence/a.txt" }, { pointer }),
        );
      });
    const box = () => screen.queryByRole("textbox", { name: "메모" }) as HTMLTextAreaElement | null;
    open("/candidates/7");
    fireEvent.click(screen.getByRole("button", { name: "더보기" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /메모…/ }));
    fireEvent.change(box() as HTMLTextAreaElement, { target: { value: "쓰던 메모" } });
    open("/candidates/8");
    expect(box()).toBeNull();
    expect(useAppStore.getState().notice?.text).toContain("저장하지 않은 메모");
    const leaving = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(leaving);
    expect(leaving.defaultPrevented).toBe(true);
    open("/candidates/7");
    expect(box()?.value).toBe("쓰던 메모");
    expect(screen.getByText(/저장하지 않은 메모입니다/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "취소" }));
    open("/candidates/8");
    open("/candidates/7");
    expect(box()).toBeNull();
  });
});
