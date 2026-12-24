import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CommandContext } from "../../contracts/command";
import { resetAppStore, useAppStore } from "../../state/store";
import { makeRef, makeRow } from "../grid/columns/common";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { propagateCommand, propagationRows } from "../review/gridTools";
import { registerRowSource, resetRowSources } from "../review/rowSource";
import { ActionDialog } from "./ActionDialog";
import { ActionsHost, ANALYZE_COMMAND, actionCommands, useActionDialog } from "./ActionsHost";
import { relatedSelection, relationReason, type SelectionProfile } from "./actionApi";
import { summarize } from "./summary";

const PROFILE: SelectionProfile = {
  total: 1,
  limit: 10_000,
  over_limit: false,
  by_collection: { files: 1 },
  timeline_rows: 0,
  time_range: null,
  by_source: {},
  by_event_type: {},
  top_paths: [],
  sample: [],
};
const loaded = makeRow(makeRef("files", "/candidates/0"), { title: "a.txt", sourcePath: "C:/a.txt" });
const viewerRow = makeRow(makeRef("files", "/candidates/9"), { title: "viewer.txt", tags: ["DLP"] });
const context = { runId: "r1", collection: "files", selectedRowKeys: [] } as unknown as CommandContext;

beforeEach(() => {
  resetAppStore({ route: { runId: "r1", collection: "files" } });
  resetRowSources();
  useActionDialog.setState({ target: null });
});
afterEach(() => {
  cleanup();
  resetRowSources();
  vi.unstubAllGlobals();
});

describe("a selection on pages that are not loaded", () => {
  it("never falls back to the viewer's row", () => {
    registerRowSource({ getSelectedRows: () => [] });
    useAppStore.setState({
      selectedRowKeys: ["files:/candidates/700"],
      viewerTarget: { runId: "r1", ref: viewerRow.ref, title: viewerRow.title } as never,
      viewerRow,
    });
    expect(propagationRows("selection")).toEqual([]);
    const analyze = actionCommands().find((command) => command.id === ANALYZE_COMMAND);
    expect(analyze?.disabledReason?.(context)).toContain("목록에 보이지 않습니다");
    expect(propagateCommand().disabledReason?.(context)).toContain("목록에 보이지 않습니다");
  });

  it("says how many selected rows the analysis leaves out", async () => {
    installFetch({ "/actions/select": () => jsonResponse(PROFILE) });
    registerRowSource({ getSelectedRows: () => [loaded] });
    useAppStore.setState({
      selectedRowKeys: [loaded.rowKey, "files:/candidates/700", "files:/candidates/701"],
    });
    renderWithClient(<ActionsHost />);
    await act(async () => {
      await actionCommands()
        .find((command) => command.id === ANALYZE_COMMAND)
        ?.run(context);
    });
    await waitFor(() => expect(screen.getByRole("note").textContent).toContain("목록에 보이지 않는 2행"));
  });
});

it("rows without a source location are named, and an empty selection is not sent", () => {
  const calls = installFetch({ "/actions/select": () => jsonResponse(PROFILE) });
  const unsaved = makeRow(makeRef("search", "unsaved"), { title: "검색 결과" });
  renderWithClient(
    <ActionDialog
      target={{ mode: "analyze", runId: "r1", rows: [unsaved], unloaded: 0 }}
      onClose={() => {}}
    />,
  );
  expect(screen.getByRole("note").textContent).toContain("출처 위치가 없는 1행");
  expect(screen.getByText("표시할 수 있는 행이 없습니다")).toBeTruthy();
  expect(calls).toHaveLength(0);
});

it("a wall clock without a zone cannot anchor a time window", () => {
  const exif = makeRow(
    makeRef("artifacts", "/artifacts/1", "media-image"),
    { title: "IMG.jpg", timestamp: "2025-06-01T09:00:00", sourcePath: "C:/IMG.jpg" },
    { details: { timestamp_timezone: "local-unknown" } },
  );
  expect(relatedSelection(exif, "time_window", 300)).toBeNull();
  expect(relationReason(exif, "time_window")).toContain("시간대를 알 수 없어");
  expect(relatedSelection(exif, "same_path", 300)).not.toBeNull();
});

it("says that more sources and event types exist than the line names", () => {
  const types = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`type-${i}`, 20 - i]));
  const line = summarize({ ...PROFILE, by_event_type: types }, "utc").find((fact) => fact.label === "이벤트");
  expect(line?.value).toContain("외 6종 이상");
});

it("a mark that answers late does not close the dialog opened after it", async () => {
  let answer: ((value: Response) => void) | undefined;
  installFetch({
    "/actions/select": () => jsonResponse(PROFILE),
    "/actions/mark": () => new Promise<Response>((resolve) => (answer = resolve)),
  });
  renderWithClient(<ActionsHost />);
  act(() => useActionDialog.getState().open({ mode: "analyze", runId: "r1", rows: [loaded], unloaded: 0 }));
  fireEvent.click(await screen.findByRole("button", { name: "1건 표시" }));
  await waitFor(() => expect(answer).toBeDefined());
  act(() => useActionDialog.getState().open({ mode: "related", runId: "r1", row: viewerRow }));
  await act(async () => {
    answer?.(jsonResponse({ updated_count: 1 }));
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
  expect(useActionDialog.getState().target?.mode).toBe("related");
});
