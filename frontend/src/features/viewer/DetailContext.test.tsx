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
import { useFilterStore } from "../filters/filterStore";
import { useGridLocalStore } from "../grid/adapter";
import { COLLECTIONS } from "../grid/columns";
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
      lastChange: false,
      changes: 2,
      undoBy: "",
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
    // X then R back to the stored 관련 있음: the status matches, but this console wrote v3 since.
    expect(verdictLine(marked(), KST, 3)).toMatchObject({ by: "", at: "", pending: true });
    expect(verdictLine(marked(), KST, 2)).toMatchObject({ by: "kim", pending: false });
  });

  it("a verdict Z put back names its own author and time, and who pressed Z", () => {
    // lee set 제외 (v1), kim pressed R (v2), then Z (v3, actor kim): the verdict is lee's again.
    const line = verdictLine(
      overlayReview(
        baseRow(),
        buildReviewMap(
          [
            mark({
              status: "excluded",
              status_by: "kim",
              status_at: "2026-11-27T03:00:00Z",
              undo_of: {
                undone_version: 2,
                undone_reviewer: "kim",
                restored_version: 1,
                restored_reviewer: "lee",
                restored_at: "2026-11-27T01:00:00Z",
                actor: "kim",
              },
            }),
          ],
          true,
        ),
      ),
      KST,
    );
    expect(line).toMatchObject({ by: "lee", at: "2026-11-27 10:00 KST", undoBy: "kim" });
    expect(line.undo).toBe("kim v2 취소 → lee v1 판정(2026-11-27 10:00 KST) 복원 (되돌린 사람 kim)");
  });

  it("a bookmark-only mark says when it last changed, naming nobody", () => {
    // The stored `reviewer` is not always who changed it (a tag deleted in the tag manager).
    const row = overlayReview(
      baseRow(),
      buildReviewMap(
        [mark({ status: "unreviewed", status_by: "", status_at: "", tags: ["북마크"], reviewer: "kim" })],
        true,
      ),
    );
    expect(verdictLine(row, KST)).toMatchObject({
      status: { id: "bookmark" },
      by: "",
      at: "2026-11-27 12:40 KST",
      lastChange: true,
    });
    // B pressed, the write not read back yet: the row shows the bookmark, the stored mark not.
    const pressed = {
      ...marked(mark({ status: "unreviewed", status_by: "", status_at: "" })),
      tags: ["북마크"],
    };
    expect(verdictLine(pressed, KST)).toMatchObject({ by: "", at: "", pending: true });
  });

  it("an older undo record without the restored verdict names only who pressed Z", () => {
    const row = overlayReview(
      baseRow(),
      buildReviewMap(
        [mark({ status_by: "kim", undo_of: { undone_version: 2, undone_reviewer: "kim", actor: "kim" } })],
        true,
      ),
    );
    const line = verdictLine(row, KST);
    expect(line).toMatchObject({ by: "", at: "", undoBy: "kim" });
    // No restored version on record: the tooltip claims nothing about what came back.
    expect(line.undo).toBe("kim v2 취소 (되돌린 사람 kim)");
  });

  it("a verdict that cleared the report flag on the server is attributed once read back", () => {
    // The row keeps an earlier optimistic 보고서 포함 flag; the stored 제외 mark has none.
    const row = {
      ...marked(mark({ status: "excluded", include_in_report: false })),
      reviewStatus: "excluded" as const,
    };
    row.fields = { ...row.fields, includeInReport: true };
    expect(verdictLine(row, KST)).toMatchObject({ by: "kim", pending: false });
  });

  it("the mark rides on the row but never shows as a record field", () => {
    const row = marked();
    expect(row.fields.reviewMark).toMatchObject({ status_by: "kim" });
    expect(Object.keys(layoutFields(row))).not.toContain("reviewMark");
  });

  it("positionText: 1-based, a lower bound marked +", () => {
    expect(positionText({ runId: "run-1", rowKey: "k", index: 2, count: 720, more: false })).toBe("3 / 720");
    expect(positionText({ runId: "run-1", rowKey: "k", index: 0, count: 250, more: true })).toBe("1 / 250+");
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
    // The mark's own case-DB target, not the row's locator (another target can share it).
    expect(calls[0]?.url).toBe("/api/runs/run-1/review-history?target_type=artifact&target_id=7");
    expect(calls[0]?.method).toBe("GET");
  });

  it("a row without an active mark says 판정 없음 and still opens its history by locator", async () => {
    // R then Z on an unmarked row: the map drops the cleared mark, both writes stay in history.
    const calls = installFetch({ "/review-history": () => jsonResponse({ entries: [] }) });
    render(<DetailContext row={baseRow()} runId="run-1" />);
    const head = screen.getByTestId("detail-context");
    expect(head.textContent).toContain("판정 없음");
    fireEvent.click(within(head).getByRole("button", { name: /판정 이력/ }));
    expect(await screen.findByText("기록된 이력이 없습니다.")).toBeTruthy();
    expect(calls[0]?.url).toBe(
      "/api/runs/run-1/review-history?collection=artifacts&locator=%2Fartifacts%2F3&kind=browser",
    );
  });

  it("an open history reloads when an assignment-only (hidden) mark's version changes", async () => {
    // The board leaves an assignment-only mark out of the map; only its version rides on the row.
    let served = 0;
    const calls = installFetch({
      "/review-history": () => {
        served += 1;
        return jsonResponse({
          entries: [
            {
              version: served,
              changed_at: "2026-11-27T03:28:00Z",
              author: `assigner-${served}`,
              changed_fields: ["assignee"],
              note_before: "",
              note_after: "",
              tags_before: [],
              tags_after: [],
              status_before: "",
              status_after: "",
            },
          ],
        });
      },
    });
    const hiddenAt = (version: number) =>
      overlayReview(
        baseRow(),
        buildReviewMap([], true, [
          {
            target_type: "artifact",
            target_id: "7",
            version,
            collection: "artifacts",
            kind: "browser",
            locator: "/artifacts/3",
          },
        ]),
      );
    const view = render(<DetailContext row={hiddenAt(1)} runId="run-1" />);
    fireEvent.click(within(screen.getByTestId("detail-context")).getByRole("button", { name: /판정 이력/ }));
    expect(await screen.findByText(/assigner-1/)).toBeTruthy();
    view.rerender(<DetailContext row={hiddenAt(2)} runId="run-1" />);
    expect(await screen.findByText(/assigner-2/)).toBeTruthy();
    expect(calls).toHaveLength(2);
  });

  it("a case.json bookmark on the review board has no case-DB history to unfold", () => {
    const legacy = COLLECTIONS.review.mapRow(
      {
        bookmark_id: "b1",
        summary: "문서",
        reference: { command: "docs", pointer: "/candidates/0" },
        review: { status: "relevant" },
      },
      0,
      { ref: { id: "review" } },
    );
    render(<DetailContext row={legacy} runId="run-1" />);
    expect(
      within(screen.getByTestId("detail-context")).queryByRole("button", { name: /판정 이력/ }),
    ).toBeNull();
  });

  it("a review-board row unfolds its own mark's history, not another target at the same path", async () => {
    // A document and a file share `/candidates/0`; the board row is the document's mark.
    const calls = installFetch({ "/review-history": () => jsonResponse({ entries: [] }) });
    const board = COLLECTIONS.review.mapRow(
      {
        _store: "case-db",
        ...mark({
          target_type: "indexed_document",
          target_id: "12",
          collection: "files",
          kind: "",
          locator: "/candidates/0",
        }),
      },
      0,
      { ref: { id: "review" } },
    );
    render(<DetailContext row={board} runId="run-1" />);
    fireEvent.click(within(screen.getByTestId("detail-context")).getByRole("button", { name: /판정 이력/ }));
    await screen.findByText("기록된 이력이 없습니다.");
    expect(calls[0]?.url).toBe("/api/runs/run-1/review-history?target_type=indexed_document&target_id=12");
  });

  it("counts the row only when the grid focuses it; ↑ ↓ run K / J and keep the keyboard focus", () => {
    const row = marked();
    const next = vi.fn();
    const prev = vi.fn();
    const off = [
      registerCommand({ id: "navigate.row.next", label: "다음 행", group: "navigate", run: next }),
      registerCommand({ id: "navigate.row.prev", label: "이전 행", group: "navigate", run: prev }),
    ];
    try {
      act(() =>
        useGridLocalStore
          .getState()
          .setListPosition({ runId: "run-1", rowKey: "other", index: 4, count: 10, more: false }),
      );
      render(<DetailContext row={row} runId="run-1" />);
      const nav = screen.getByRole("group", { name: "지금 조건의 목록에서 위치" });
      // Another row's place: no count for this one and both buttons inert; the group (and a
      // focused button) stays.
      expect(nav.textContent).toContain("–");
      expect(nav.textContent).not.toContain("/ 10");
      const down = within(nav).getByRole("button", { name: "다음 행 (J)" });
      expect(down.getAttribute("aria-disabled")).toBe("true");
      fireEvent.click(down);
      expect(next).not.toHaveBeenCalled();
      down.focus();
      act(() =>
        useGridLocalStore
          .getState()
          .setListPosition({ runId: "run-1", rowKey: row.rowKey, index: 0, count: 10, more: false }),
      );
      expect(screen.getByRole("group", { name: "지금 조건의 목록에서 위치" })).toBe(nav);
      expect(document.activeElement).toBe(down);
      expect(nav.textContent).toContain("1 / 10");
      // At the first row ↑ is aria-disabled (still focusable), says why and runs nothing.
      const up = within(nav).getByRole("button", { name: "이전 행 (K)" });
      expect(up.getAttribute("aria-disabled")).toBe("true");
      expect((up as HTMLButtonElement).disabled).toBe(false);
      expect(up.textContent).toContain("첫 행입니다");
      fireEvent.click(up);
      expect(prev).not.toHaveBeenCalled();
      fireEvent.click(down);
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

  it("a status filter on the loaded pages of a longer list is a lower bound (n / m+)", async () => {
    // 3,000 files, 관련 있음 filtered on the rows loaded so far: one match there, more pages unseen.
    installFetch({
      "/files": filesHandler(3000),
      "/review-map": () =>
        jsonResponse({
          marks: [
            mark({
              target_type: "file_record",
              target_id: "1",
              collection: "files",
              kind: "",
              locator: "/candidates/0",
            }),
          ],
          exists: true,
          truncated: false,
        }),
    });
    act(() => useFilterStore.getState().patchFilters({ statuses: ["relevant"] }));
    try {
      renderWithClient(<DataGrid />);
      await waitFor(() =>
        expect(useGridLocalStore.getState().listPosition).toMatchObject({ index: 0, count: 1, more: true }),
      );
      // The count is a lower bound: ↓ / J cannot reach the rest from here, so ↓ is off at the
      // loaded end rather than promising more.
      render(<DetailContext row={useGridLocalStore.getState().focusedRow as GridRow} runId="run-1" />);
      const nav = screen.getByRole("group", { name: "지금 조건의 목록에서 위치" });
      expect(nav.textContent).toContain("1 / 1+");
      const down = within(nav).getByRole("button", { name: "다음 행 (J)" });
      expect(down.getAttribute("aria-disabled")).toBe("true");
      expect(down.textContent).toContain("불러온 행의 끝입니다");
    } finally {
      act(() => useFilterStore.getState().clearFilters());
    }
  });
});
