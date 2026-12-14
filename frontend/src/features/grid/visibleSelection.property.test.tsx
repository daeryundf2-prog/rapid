import { act, fireEvent, waitFor } from "@testing-library/react";
import * as fc from "fast-check";
import { expect, it, vi } from "vitest";
import { reviewScope } from "../../commands/verdict";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import { filesHandler, installFetch, mockLayout, renderWithClient, resetGridStore } from "./testSupport";

it("limits the displayed selection and batch verdict to rows surviving the grid filter", {
  timeout: 30_000,
}, async () => {
  const restoreLayout = mockLayout();
  const action = fc.constantFrom("all", "one", "none", "selectAll", "clear", "toggle");
  try {
    await fc.assert(
      fc.asyncProperty(fc.array(action, { minLength: 1, maxLength: 9 }), async (actions) => {
        resetGridStore();
        installFetch({ "/files": filesHandler(4) });
        const view = renderWithClient(<DataGrid />);
        const domRows = () =>
          Array.from(view.container.querySelectorAll<HTMLElement>("[data-row-key][data-index]"));
        try {
          await waitFor(() => expect(domRows()).toHaveLength(4));
          const allKeys = domRows().map((row) => row.dataset.rowKey as string);
          let visible = allKeys;
          const checked = new Set<string>();
          for (const step of actions) {
            if (step === "all" || step === "one" || step === "none") {
              const q = { all: "", one: "file-2.txt", none: "no-such-file" }[step];
              act(() => useGridLocalStore.getState().setRoute({ q }));
              visible = step === "all" ? allKeys : step === "one" ? allKeys.slice(2, 3) : [];
              await waitFor(() => expect(domRows().map((row) => row.dataset.rowKey)).toEqual(visible));
            } else {
              const row = domRows()[0];
              if (row) {
                if (step === "selectAll") {
                  fireEvent.keyDown(row, { key: "a", ctrlKey: true });
                  checked.clear();
                  for (const key of visible) checked.add(key);
                } else if (step === "clear") {
                  fireEvent.keyDown(row, { key: "Escape" });
                  checked.clear();
                } else {
                  fireEvent.mouseDown(row, { button: 0, ctrlKey: true });
                  const key = row.dataset.rowKey as string;
                  if (checked.has(key)) checked.delete(key);
                  else checked.add(key);
                }
              }
            }
            const rows = domRows();
            expect(rows.map((row) => row.dataset.rowKey)).toEqual(visible);
            const actionable = visible.filter((key) => checked.has(key));
            expect(
              rows
                .filter((row) => row.getAttribute("aria-selected") === "true")
                .map((row) => row.dataset.rowKey),
            ).toEqual(actionable);
            const remembered = [...useGridLocalStore.getState().selectedKeys];
            expect(new Set(remembered)).toEqual(checked);
            if (checked.size >= 2) {
              const scope = reviewScope({ runId: "run-1", selectedRowKeys: remembered });
              expect(scope.rows.map((r) => r.rowKey)).toEqual(actionable);
              expect(scope.hidden).toBe(checked.size - actionable.length);
            }
          }
        } finally {
          view.unmount();
          view.client.clear();
        }
      }),
      { seed: 197, numRuns: 15, examples: [[["selectAll", "one", "none", "all", "clear"]]] },
    );
  } finally {
    restoreLayout();
    vi.unstubAllGlobals();
  }
});
