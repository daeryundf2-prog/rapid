// biome-ignore-all lint/a11y: tests drive the grid and the detail head through their DOM roles
/**
 * craft-study S3: the viewer's 상세 머리 — the row's place in the list under the current conditions
 * ("3 / 600", ↑ ↓) and one line of its verdict history (who set it, when, how many changes), which
 * unfolds into the mark's change history. The verdict facts ride on the row from the review map.
 */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReviewMapMark } from "../../api/caseDb";
import { registerCommand } from "../../commands/registry";
import type { GridRow } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import { useGridLocalStore } from "../grid/adapter";
import { makeRef, makeRow } from "../grid/columns/common";
import { DataGrid } from "../grid/DataGrid";
import { buildReviewMap, overlayReview } from "../grid/reviewMap";
import {
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "../grid/testSupport";
import { DetailContext, positionText, verdictLine } from "./DetailContext";
import { layoutFields } from "./fieldSheets";

const KST = "Asia/Seoul";

function mark(over: Partial<ReviewMapMark> = {}): ReviewMapMark {
  return {
    citation_id: "C-1",
    target_type: "artifact",
    target_id: "7",
    status: "relevant",
    tags: [],
    note: "",
    include_in_report: false,
    updated_at: "2026-11-27T03:40:00Z",
    reviewer: "lee",
    status_by: "kim",
    status_at: "2026-11-27T03:28:00Z",
    change_count: 2,
    version: 2,
    collection: "artifacts",
    kind: "browser",
    locator: "/artifacts/3",
    ...over,
  };
}

const baseRow = (): GridRow =>
  makeRow(makeRef("artifacts", "/artifacts/3", "browser"), {
    title: "History",
    timestamp: "2026-10-22T05:10:00Z",
    sourcePath: "C:/Users/alice/History",
  });

const marked = (m: ReviewMapMark = mark()) => overlayReview(baseRow(), buildReviewMap([m], true));

describe("verdictLine", () => {
  it("names who set the verdict, when (display zone) and how many changes", () => {
    expect(verdictLine(marked(), KST)).toEqual({
      status: { id: "relevant", label: "관련 있음" },
      by: "kim",
      at: "2026-11-27 12:28 KST",
      changes: 2,
      undo: "",
      pending: false,
    });
  });

  it("an unnamed verdict says 이름 없음; a row without a mark has no attribution", () => {
    expect(verdictLine(marked(mark({ status_by: "web-ui" })), KST).by).toBe("이름 없음");
    expect(verdictLine(baseRow(), KST)).toMatchObject({ status: null, by: "", at: "", changes: 0 });
  });

  it("a verdict not yet read back is not attributed to the stored mark's author", () => {
    // The row was just marked 제외 (optimistic); the map still says kim's 관련 있음.
    const row = { ...marked(), reviewStatus: "excluded" as const };
    expect(verdictLine(row, KST)).toMatchObject({ by: "", at: "", pending: true });
  });

  it("a verdict Z put back names the undo", () => {
    const line = verdictLine(
      marked(
        mark({
          status_by: "lee",
          undo_of: {
            undone_version: 2,
            undone_reviewer: "kim",
            restored_version: 1,
            restored_reviewer: "lee",
            actor: "kim",
          },
        }),
      ),
      KST,
    );
    expect(line.undo).toBe("kim v2 취소 → lee v1 판정 복원 (되돌린 사람 kim)");
  });

  it("the mark rides on the row but never shows as a record field", () => {
    const row = marked();
    expect(row.fields.reviewMark).toMatchObject({ status_by: "kim" });
    expect(Object.keys(layoutFields(row))).not.toContain("reviewMark");
  });

  it("positionText: 1-based, a lower bound marked +", () => {
    expect(positionText({ rowKey: "k", index: 2, count: 720, more: false })).toBe("3 / 720");
    expect(positionText({ rowKey: "k", index: 0, count: 250, more: true })).toBe("1 / 250+");
  });
});

describe("DetailContext", () => {
  beforeEach(() => {
    resetGridStore();
    useAppStore.setState((s) => ({ route: { ...s.route, tz: KST } }));
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("shows the verdict line and unfolds the history from GET /review-history", async () => {
    const calls = installFetch({
      "/review-history": () =>
        jsonResponse({
          entries: [
            {
              version: 2,
              changed_at: "2026-11-27T03:28:00Z",
              author: "kim",
              changed_fields: ["status"],
              note_before: "",
              note_after: "",
              tags_before: [],
              tags_after: [],
              status_before: "needs-review",
              status_after: "relevant",
            },
            {
              version: 1,
              changed_at: "2026-11-26T01:00:00Z",
              author: "lee",
              changed_fields: ["status"],
              note_before: "",
              note_after: "",
              tags_before: [],
              tags_after: [],
              status_before: "",
              status_after: "needs-review",
            },
          ],
        }),
    });
    render(<DetailContext row={marked()} runId="run-1" />);
    const head = screen.getByTestId("detail-context");
    expect(head.textContent).toContain("관련 있음 · kim · 2026-11-27 12:28 KST · 변경 2회");
    // Nothing is fetched until the examiner unfolds it.
    expect(calls).toHaveLength(0);
    const toggle = within(head).getByRole("button", { name: /판정 이력/ });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const list = await screen.findByRole("list", { name: "판정 이력 (최근 것부터)" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0]?.textContent).toContain("상태: 재검토 → 관련 있음");
    expect(calls[0]?.url).toBe(
      "/api/runs/run-1/review-history?collection=artifacts&locator=%2Fartifacts%2F3&kind=browser",
    );
    expect(calls[0]?.method).toBe("GET");
  });

  it("a row without a mark says 판정 없음 and offers no history", () => {
    render(<DetailContext row={baseRow()} runId="run-1" />);
    const head = screen.getByTestId("detail-context");
    expect(head.textContent).toContain("판정 없음");
    expect(within(head).queryByRole("button", { name: /판정 이력/ })).toBeNull();
  });

  it("shows the list position only for the row the grid has focused; ↑ ↓ run K / J", () => {
    const row = marked();
    const next = vi.fn();
    const prev = vi.fn();
    const off = [
      registerCommand({ id: "navigate.row.next", label: "다음 행", group: "navigate", run: next }),
      registerCommand({ id: "navigate.row.prev", label: "이전 행", group: "navigate", run: prev }),
    ];
    try {
      act(() =>
        useGridLocalStore.getState().setListPosition({ rowKey: "other", index: 4, count: 10, more: false }),
      );
      render(<DetailContext row={row} runId="run-1" />);
      expect(screen.queryByRole("group", { name: "지금 조건의 목록에서 위치" })).toBeNull();
      act(() =>
        useGridLocalStore
          .getState()
          .setListPosition({ rowKey: row.rowKey, index: 0, count: 10, more: false }),
      );
      const nav = screen.getByRole("group", { name: "지금 조건의 목록에서 위치" });
      expect(nav.textContent).toContain("1 / 10");
      expect((within(nav).getByRole("button", { name: "이전 행 (K)" }) as HTMLButtonElement).disabled).toBe(
        true,
      );
      fireEvent.click(within(nav).getByRole("button", { name: "다음 행 (J)" }));
      return waitFor(() => expect(next).toHaveBeenCalledTimes(1));
    } finally {
      for (const unregister of off) unregister();
    }
  });
});

describe("DataGrid publishes the focused row's place in the list", () => {
  let restoreLayout: () => void;
  beforeEach(() => {
    resetGridStore();
    restoreLayout = mockLayout();
  });
  afterEach(() => {
    cleanup();
    restoreLayout();
    vi.unstubAllGlobals();
  });

  it("index of the focused row out of the list's total; cleared when the grid unmounts", async () => {
    installFetch({ "/files": filesHandler(600) });
    const view = renderWithClient(<DataGrid />);
    const rows = () => screen.queryAllByRole("row").filter((r) => r.hasAttribute("data-index"));
    await waitFor(() => expect(rows().length).toBeGreaterThan(0));
    const rowAt = (i: number) =>
      rows().find((r) => r.getAttribute("data-index") === String(i)) as HTMLElement;
    fireEvent.keyDown(rowAt(0), { key: "j" });
    fireEvent.keyDown(rowAt(1), { key: "j" });
    await waitFor(() =>
      expect(useGridLocalStore.getState().listPosition).toMatchObject({ index: 2, count: 600, more: false }),
    );
    expect(useGridLocalStore.getState().listPosition?.rowKey).toBe(
      useGridLocalStore.getState().focusedRowKey,
    );
    view.unmount();
    expect(useGridLocalStore.getState().listPosition).toBeNull();
  });
});
