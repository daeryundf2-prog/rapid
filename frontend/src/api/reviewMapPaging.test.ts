import { afterEach, describe, expect, it, vi } from "vitest";
import { installFetch, jsonResponse } from "../features/grid/testSupport";
import { getReviewMap } from "./caseDb";
import { fetchReviewRows } from "./collections";

const mark = (target: string, updated: string, rowId: number) => ({
  target_type: "artifact",
  target_id: target,
  status: "relevant",
  tags: [],
  note: "",
  include_in_report: false,
  updated_at: updated,
  row_id: rowId,
  collection: "",
  kind: "",
  locator: "",
});

// WHY: three pages by row id (after=0, 2, 4) of verdict marks; each page is in board order, the pages are not.
const PAGES: Record<string, unknown> = {
  "0": {
    run_id: "r1",
    marks: [mark("2", "2026-12-01T00:00:05+00:00", 2), mark("1", "2026-12-01T00:00:01+00:00", 1)],
    hidden: [],
    truncated: false,
    next_after: 2,
  },
  "2": {
    run_id: "r1",
    marks: [mark("3", "2026-12-01T00:00:09+00:00", 3), mark("4", "2026-12-01T00:00:05+00:00", 4)],
    hidden: [],
    truncated: false,
    next_after: 4,
  },
  "4": {
    run_id: "r1",
    marks: [mark("5", "2026-12-01T00:00:02+00:00", 5)],
    hidden: [{ target_type: "artifact", target_id: "6", version: 3, collection: "", kind: "", locator: "" }],
    truncated: false,
    next_after: null,
  },
};

afterEach(() => vi.unstubAllGlobals());

describe("review map pages", () => {
  it("reads every page by row id, with no total cap, and merges them into board order", async () => {
    const calls = installFetch({
      "/review-map": (url) => jsonResponse(PAGES[url.searchParams.get("after") ?? ""] ?? {}, 200),
    });
    const map = await getReviewMap("r1");
    expect(calls.map((call) => new URL(call.url, "http://x").searchParams.get("after"))).toEqual([
      "0",
      "2",
      "4",
    ]);
    expect(calls.every((call) => new URL(call.url, "http://x").searchParams.get("limit") === "10000")).toBe(
      true,
    );
    // WHY: newest verdict change first; the 00:00:05 tie goes to the newer row (4 before 2), as the server orders.
    expect(map.marks.map((m) => m.target_id)).toEqual(["3", "4", "2", "5", "1"]);
    expect(map.hidden?.map((entry) => entry.target_id)).toEqual(["6"]);
    expect(map.truncated).toBe(false);
  });

  it("the review board lists every paged mark instead of refusing a large case", async () => {
    installFetch({
      "/review-map": (url) => jsonResponse(PAGES[url.searchParams.get("after") ?? ""] ?? {}, 200),
      "/case": () => jsonResponse({ exists: false, case: null }),
    });
    const page = await fetchReviewRows("r1");
    expect(page.rows.map((row) => row.target_id)).toEqual(["3", "4", "2", "5", "1"]);
  });

  it("refuses a cursor that does not move instead of paging forever", async () => {
    installFetch({
      "/review-map": () =>
        jsonResponse({ run_id: "r1", marks: [], hidden: [], truncated: false, next_after: 0 }),
    });
    await expect(getReviewMap("r1")).rejects.toThrow("검토 목록을 확인할 수 없습니다.");
  });
});
