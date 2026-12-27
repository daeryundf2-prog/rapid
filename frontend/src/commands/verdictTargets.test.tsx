/**
 * Write targets of the review keys through the real grid and shortcut dispatch (D28-01/02):
 * a wrong target is worse than no write.
 */
import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { connectGridToShell } from "../app/gridBridge";
import { DataGrid } from "../features/grid/DataGrid";
import { resetCaseDbHandles } from "../features/grid/reviewActions";
import {
  deferred,
  filesHandler,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "../features/grid/testSupport";
import { listRow } from "../features/review/listedRow.testSupport";
import { resetRowSources } from "../features/review/rowSource";
import { resetTagKeyFlights } from "../features/review/tagKeys";
import { resetCaseTagStore } from "../features/review/tagStore";
import { targetAsGridRow } from "../features/viewer/reviewTarget";
import { dispatchShortcut } from "../shortcuts";
import { resetAppStore, useAppStore } from "../state/store";
import { registerCommands, resetCommandRegistry } from "./registry";
import { reviewCommands } from "./review";

const key = (k: string, code: string) => new KeyboardEvent("keydown", { key: k, code });

beforeEach(() => {
  resetGridStore();
  resetCommandRegistry();
  resetCaseDbHandles();
  resetCaseTagStore();
  resetTagKeyFlights();
  resetAppStore({ route: { runId: "run-1", collection: "files" } });
  registerCommands(reviewCommands(null));
});
afterEach(() => {
  cleanup();
  resetRowSources();
  vi.unstubAllGlobals();
});

it("R/I/X/B after a zero-result filter write nothing; one selected row shown again is the only target", async () => {
  const restore = mockLayout();
  const disconnect = connectGridToShell();
  try {
    const calls = installFetch({
      "/files": filesHandler(3),
      "/case-db/ensure": () => jsonResponse({ database: "case.db", case_id: "test" }),
      "/review-batch": () => jsonResponse({ ok: true }),
    });
    renderWithClient(<DataGrid />);
    const rows = () => screen.queryAllByRole("row").filter((r) => r.hasAttribute("data-index"));
    await waitFor(() => expect(rows()).toHaveLength(3));
    fireEvent.mouseDown(rows()[0] as HTMLElement, { ctrlKey: true });
    fireEvent.mouseDown(rows()[1] as HTMLElement, { ctrlKey: true });
    await waitFor(() => expect(useAppStore.getState().selectedRowKeys).toHaveLength(2));
    // The filter hides every row, then shows /candidates/0 (file-0.txt) again.
    act(() => useAppStore.getState().patchRoute({ q: "absent-fixture" }));
    await waitFor(() => expect(rows()).toHaveLength(0));
    for (const [k, code] of [
      ["r", "KeyR"],
      ["i", "KeyI"],
      ["x", "KeyX"],
      ["b", "KeyB"],
      ["1", "Digit1"],
    ] as const) {
      act(() => {
        dispatchShortcut(key(k, code));
      });
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
    // No write at all (verdicts, and the digit's tag lookup and tag write).
    expect(calls.filter((c) => !c.url.includes("/files"))).toEqual([]);

    act(() => useAppStore.getState().patchRoute({ q: "file-0" }));
    await waitFor(() => expect(rows()).toHaveLength(1));
    act(() => {
      dispatchShortcut(key("r", "KeyR"));
    });
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/review-batch"))).toBe(true));
    // Request bodies are this console's own JSON: the review-batch shape.
    const writes = calls.filter((c) => c.url.endsWith("/review-batch")).map((c) => c.body) as Array<{
      targets: Array<{ locator: string }>;
    }>;
    expect(writes.map((w) => w.targets.map((t) => t.locator))).toEqual([["/candidates/0"]]);
  } finally {
    disconnect();
    restore();
  }
});

it("a digit pressed on row A while tag bindings load tags A, not the row the cursor moved to", async () => {
  const at = (n: number) =>
    targetAsGridRow({
      runId: "run-1",
      ref: { collection: "files", locator: `/candidates/${n}` },
      sourcePath: `C:/sample/${n}.txt`,
    });
  const { promise: waiting, resolve: release } = deferred<Response>();
  const calls = installFetch({
    "/review-counts": () => waiting,
    "/case-db/ensure": () => jsonResponse({ database: "case.db", case_id: "test" }),
    "/review-batch": () => jsonResponse({ ok: true }),
  });
  const list = listRow(at(0), "run-1");
  expect(dispatchShortcut(key("1", "Digit1"))).toBe(true);
  await waitFor(() => expect(calls.some((c) => c.url.includes("review-counts"))).toBe(true));
  list.show(at(1));
  release(jsonResponse({ exists: false }));
  await waitFor(() => expect(calls.some((c) => c.url.endsWith("/review-batch"))).toBe(true));
  const write = calls.find((c) => c.url.endsWith("/review-batch"))?.body as {
    targets: Array<{ locator: string }>;
    add_tags: string[];
  };
  expect(write.targets.map((t) => t.locator)).toEqual(["/candidates/0"]);
  expect(write.add_tags).toEqual(["우선순위 1"]);
});
