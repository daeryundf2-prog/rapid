import { afterEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import { COLLECTIONS } from "../columns";
import type * as ReviewActions from "../reviewActions";
import { applyNote, applyReviewAction } from "../reviewActions";
import { type GridCommandHost, rowMenuTargets } from "./host";
import { gridScopeContext, runBatch, runNote } from "./run";

vi.mock("../reviewActions", async (importOriginal) => {
  const actual = await importOriginal<typeof ReviewActions>();
  return {
    ...actual,
    applyNote: vi.fn(async (_runId: string, rows: GridRow[]) => ({ applied: rows.length, store: "case-db" })),
    applyReviewAction: vi.fn(async (_runId: string, rows: GridRow[]) => ({
      applied: rows.length,
      store: "case-db",
    })),
  };
});

afterEach(() => {
  vi.clearAllMocks();
});

const fileRow = (i: number): GridRow =>
  COLLECTIONS.files.mapRow({ path: `C:/ev/f${i}.txt`, name: `f${i}.txt` }, i, { ref: { id: "files" } });

function hostWithHiddenTicks(): GridCommandHost {
  const rows = [fileRow(1), fileRow(2), fileRow(3), fileRow(4)];
  const shown = new Set([rows[0]?.rowKey, rows[2]?.rowKey]);
  return {
    runId: "r1",
    collection: { id: "files" },
    getFocusedRow: () => rows[0],
    getSelectedRows: () => rows,
    isShown: (key) => shown.has(key),
    openRow: () => {},
    setFilter: () => {},
    navigate: () => {},
    patchRows: () => () => {},
    toast: () => {},
    refetch: () => {},
    showExtract: () => {},
    openTagPrompt: () => {},
    runIsActive: false,
  };
}

const keysOf = (rows: GridRow[]) => rows.map((row) => row.rowKey);

describe("batch tools skip selected rows a filter hides", () => {
  it("saves a batch note only on the selected rows on screen", async () => {
    const host = hostWithHiddenTicks();
    await runNote(host, "메모");
    const rows = vi.mocked(applyNote).mock.calls[0]?.[1] ?? [];
    expect(keysOf(rows)).toEqual([fileRow(1).rowKey, fileRow(3).rowKey]);
  });

  it("tags only the selected rows on screen", async () => {
    const host = hostWithHiddenTicks();
    await runBatch(host, "tag", "의심");
    const rows = vi.mocked(applyReviewAction).mock.calls[0]?.[1] ?? [];
    expect(keysOf(rows)).toEqual([fileRow(1).rowKey, fileRow(3).rowKey]);
  });

  it("row-menu targets (extract / OCR) leave hidden ticks out", () => {
    expect(keysOf(rowMenuTargets(hostWithHiddenTicks()))).toEqual([fileRow(1).rowKey, fileRow(3).rowKey]);
  });
});

describe("verdict scope context", () => {
  it("passes every selected key, not only the loaded rows on screen", () => {
    const host: GridCommandHost = {
      ...hostWithHiddenTicks(),
      getSelectedRows: () => [fileRow(1)],
      getSelectedKeys: () => [fileRow(1).rowKey, fileRow(2).rowKey, fileRow(3).rowKey],
    };
    const ctx = gridScopeContext(host, {
      runId: "r1",
      collection: "files",
      selectedRowKeys: [],
      focusedRowKey: null,
      viewerHasTarget: true,
      runIsActive: false,
    });
    expect(ctx.selectedRowKeys).toEqual([fileRow(1).rowKey, fileRow(2).rowKey, fileRow(3).rowKey]);
  });
});
