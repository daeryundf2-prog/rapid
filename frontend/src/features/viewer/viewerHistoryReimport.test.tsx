import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { resetAppStore, useAppStore } from "../../state/store";
import { artifactsCollection } from "../grid/columns/artifacts";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { getViewerRow, getViewerTarget, resetViewerAdapter } from "./adapter";
import { importedJob, REIMPORTS, replaceRun } from "./reimport.testSupport";
import { useViewerHistory } from "./useViewerHistory";

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetArtifactCountsCache();
  resetViewerAdapter();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each(REIMPORTS)("Alt+← never returns to a record of the replaced result after a %s", async (change) => {
  installFetch({ "/runs/import": () => jsonResponse(importedJob("first")) });
  const record = (index: number, title: string): GridRow =>
    artifactsCollection.mapRow({ _kind: "browser", _index: index, details: { title } }, index, {
      ref: { id: "artifacts", kind: "browser" },
    });
  const shown = (index: number, title: string): { target: ViewerTarget; row: GridRow } => {
    const row = record(index, title);
    return { row, target: { runId: "run-1", ref: row.ref, sourcePath: null } };
  };
  const open = (props: ReturnType<typeof shown>) =>
    renderHook(({ target, row }) => useViewerHistory(target, row), { initialProps: props });
  const { wrapper } = queryWrapper();
  const first = open(shown(0, "old"));
  first.rerender(shown(1, "old"));
  expect(first.result.current.canBack()).toBe(true);
  first.unmount();
  await replaceRun(change, wrapper);
  const second = open(shown(1, "new"));
  expect(second.result.current.canBack()).toBe(false);
  second.rerender(shown(2, "new"));
  expect(second.result.current.canBack()).toBe(true);
  second.result.current.back();
  expect(getViewerRow()?.fields.details).toEqual({ title: "new" });
});

it("Alt+← still reaches a record that was opened before the list of cases came", () => {
  resetAppStore({ runs: [] });
  const target = (locator: string): ViewerTarget => ({
    runId: "run-1",
    ref: { collection: "files", locator },
    sourcePath: null,
  });
  const view = renderHook(({ at }) => useViewerHistory(at, null), {
    initialProps: { at: target("/candidates/0") },
  });
  view.rerender({ at: target("/candidates/1") });
  act(() => useAppStore.setState({ runs: [importedJob("first")] }));
  expect(view.result.current.canBack()).toBe(true);
});

it("a row named by the address alone is one step with the same row from the list", () => {
  resetAppStore({ runs: [importedJob("first")] });
  const at = (index: number, sourcePath: string | null): ViewerTarget => ({
    runId: "run-1",
    ref: { collection: "files", locator: `/candidates/${index}` },
    sourcePath,
  });
  const view = renderHook(({ target }) => useViewerHistory(target, null), {
    initialProps: { target: at(1, "C:/one") },
  });
  for (const target of [at(4, "C:/four"), at(4, null), at(4, "C:/four")]) view.rerender({ target });
  act(() => view.result.current.back());
  expect(getViewerTarget()).toMatchObject({ sourcePath: "C:/one" });
  act(() => view.result.current.forward());
  for (const target of [at(7, null), at(7, "C:/seven")]) view.rerender({ target });
  act(() => view.result.current.back());
  expect(getViewerTarget()).toMatchObject({ sourcePath: "C:/four" });
});
