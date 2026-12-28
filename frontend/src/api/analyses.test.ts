import { afterEach, expect, it, vi } from "vitest";
import { fetchAnalysisRowsPage } from "./analyses";

afterEach(() => {
  vi.unstubAllGlobals();
});
it("does not infer a final zero for unreadable analysis rows", async () => {
  vi.stubGlobal("fetch", async () =>
    Response.json({
      rows: [],
      matched: null,
      pagination: { filtered: true, truncated: true, has_more: false, unreadable_rows: 3 },
    }),
  );
  expect(
    await fetchAnalysisRowsPage("synthetic", "job", { pathContains: "test", offset: 0, limit: 250 }),
  ).toMatchObject({ total: null, truncated: true, unreadableRows: 3 });
});
