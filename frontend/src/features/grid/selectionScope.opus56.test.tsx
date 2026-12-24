// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
import { act, cleanup, configure, fireEvent, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { getReviewMap, type ReviewMapMark } from "../../api/caseDb";
import type { GridRow } from "../../contracts/collection";
import { resetAppStore } from "../../state/store";
import { useGridLocalStore } from "./adapter";
import { collectionDef } from "./columns";
import { rowTimeZone } from "./columns/common";
import { DataGrid } from "./DataGrid";
import { buildReviewMap, overlayReview } from "./reviewMap";
import {
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

configure({ asyncUtilTimeout: 5000 });

const mark = (i: number): ReviewMapMark => ({
  citation_id: `R${i}`,
  target_type: "file_record",
  target_id: String(i),
  status: "relevant",
  tags: [],
  note: `기존 메모 ${i}`,
  include_in_report: false,
  updated_at: "2026-01-01T00:00:00Z",
  version: 1,
  collection: "files",
  kind: "",
  locator: `/candidates/${i}`,
  title: `file-${i}.txt`,
  path: `C:/e/file-${i}.txt`,
});

let restoreLayout: () => void;
beforeEach(() => {
  resetAppStore({ route: { runId: "run-1", collection: "files" } });
  resetGridStore();
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  restoreLayout();
});

describe("a selection a filter partly hides", () => {
  it.each([
    ["review board", { id: "review" }, "file-2"],
    ["files", { id: "files" }, "file-2.txt"],
  ] as const)(
    "%s: a note reaches only the shown rows and names the hidden ones",
    async (_, collection, q) => {
      useGridLocalStore.getState().setRoute({ collection });
      const calls = installFetch({
        "/files": filesHandler(4),
        "/review-map": () => jsonResponse({ marks: [0, 1, 2, 3].map(mark), exists: true, truncated: false }),
        "/case-db/ensure": () => jsonResponse({ database: "d", case_id: "c" }),
        "/case-db/review-batch": () => jsonResponse({ updated_count: 1, targets: [], marks: [] }),
        "/case": () => jsonResponse({ exists: false, case: null }),
      });
      const { container } = renderWithClient(<DataGrid />);
      const rows = () => Array.from(container.querySelectorAll<HTMLElement>("[data-row-key][data-index]"));
      await waitFor(() => expect(rows()).toHaveLength(4));
      fireEvent.keyDown(rows()[0] as HTMLElement, { key: "a", ctrlKey: true });
      act(() => useGridLocalStore.getState().setRoute({ q }));
      await waitFor(() => expect(rows()).toHaveLength(1));
      expect(container.querySelector(".grid-batch-count")?.textContent).toBe("선택 1건 · 숨은 선택 3건 제외");
      fireEvent.click(container.querySelector('[data-command="grid.batch.note"]') as HTMLElement);
      const note = await waitFor(() => {
        const area = container.querySelector<HTMLTextAreaElement>(".note-form textarea");
        expect(area).toBeTruthy();
        return area as HTMLTextAreaElement;
      });
      fireEvent.change(note, { target: { value: "일괄 메모" } });
      fireEvent.submit(note.closest("form") as HTMLFormElement);
      const sent = () =>
        calls.find((call) => call.url.includes("review-batch"))?.body as { targets: unknown[] };
      await waitFor(() => expect(sent()?.targets).toHaveLength(1));
      await waitFor(() =>
        expect(useGridLocalStore.getState().toasts.at(-1)?.message).toContain("숨은 선택 3건 제외"),
      );
    },
  );
});

describe("the review map", () => {
  it("shows a document's verdict in the matched list too", () => {
    const map = buildReviewMap(
      [{ ...mark(7), collection: "docs", locator: "/candidates/7", results_locator: "/results/2" }],
      true,
    );
    const row = (locator: string) =>
      ({ rowKey: locator, ref: { collection: "docs", locator }, tags: [], fields: {} }) as unknown as GridRow;
    for (const locator of ["/candidates/7", "/results/2"]) {
      const shown = overlayReview(row(locator), map);
      expect([shown.reviewStatus, shown.fields.markVersion]).toEqual(["relevant", 1]);
    }
    expect(overlayReview(row("/results/7"), map).reviewStatus).toBeUndefined();
  });

  it("an unreadable case DB is an error, not an empty list", async () => {
    installFetch({ "/review-map": () => jsonResponse({ exists: true, marks: [], unreadable: ["case_db"] }) });
    await expect(getReviewMap("run-1")).rejects.toThrow("확인하지 못했습니다");
  });
});

it("a search hit keeps the zone label of a wall clock", () => {
  const def = collectionDef("search");
  const ref = { id: "search" } as const;
  const hit = (extra: object) =>
    def.mapRow({ doc_id: 1, collection: "analysis", locator: "/rows/0", title: "x", ...extra }, 0, { ref });
  const local = hit({ ts: "2024-03-05T23:30:00", timestamp_timezone: "local-unknown" });
  expect([local.timestamp, rowTimeZone(local)]).toEqual(["2024-03-05T23:30:00", "local-unknown"]);
  expect(rowTimeZone(hit({ ts: "2024-03-05T23:30:00.000Z", timestamp_timezone: null }))).toBe("UTC");
});
