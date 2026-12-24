/** Z takes back the last mark, wherever it was made: a mark Z did not know made it undo an older one. */
import { cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { GridRow } from "../contracts/collection";
import { makeRef, makeRow } from "../features/grid/columns/common";
import { resetCaseDbHandles } from "../features/grid/reviewActions";
import { installFetch, jsonResponse, queryWrapper } from "../features/grid/testSupport";
import { resetMarkVersions } from "../features/review/markVersions";
import { registerRowSource, resetRowSources } from "../features/review/rowSource";
import { useReportChecklist } from "../features/stages/useReportChecklist";
import { applyMark } from "../features/viewer/citation";
import { useRowVerdicts } from "../features/viewer/useRowVerdicts";
import { SelectionBar } from "../features/views/SelectionBar";
import { resetAppStore } from "../state/store";
import { registerCommands, resetCommandRegistry, runCommand } from "./registry";
import { reviewCommands } from "./review";
import { useVerdictPrefs, useVerdictUndo } from "./verdict";

const board = vi.hoisted(() => ({ rows: [] as unknown[] }));
vi.mock("../features/review/boardModel", async (original) => ({
  ...(await original<typeof import("../features/review/boardModel")>()),
  useReviewBoardRows: () => ({ isSuccess: true, isPending: false, isError: false, data: board.rows }),
}));

const RUN = "run-z";
const fileRow = (n: number, extra: Partial<GridRow> = {}): GridRow => ({
  ...makeRow(
    makeRef("files", `/candidates/${n}`),
    { title: `${n}.log`, sourcePath: `C:/x/${n}.log` },
    { pointer: `/candidates/${n}` },
  ),
  ...extra,
});
const earlier = fileRow(1);
const later = fileRow(2);
const relevant = fileRow(2, { reviewStatus: "relevant" });
const targetOf = (row: GridRow) => ({
  runId: RUN,
  ref: row.ref,
  sourcePath: row.sourcePath,
});

type Body = Record<string, unknown> & { targets: Array<{ locator?: string; target_id?: string }> };
let bodies: Body[];

beforeEach(() => {
  resetCommandRegistry();
  resetRowSources();
  resetCaseDbHandles();
  resetMarkVersions();
  useVerdictUndo.getState().clear();
  useVerdictPrefs.getState().setAdvance("stay");
  resetAppStore({ route: { runId: RUN, collection: "files", tz: "utc" } });
  registerRowSource({ getSelectedRows: () => [], getFocusedRow: () => earlier });
  registerCommands(reviewCommands(null));
  bodies = [];
  installFetch({
    "/case-db/ensure": () => jsonResponse({ database: "/d.db", case_id: "c" }),
    "/case-db/review-batch": (_url, init) => {
      bodies.push(JSON.parse(String(init?.body)) as Body);
      return jsonResponse({ updated_count: 1, targets: [], marks: [] });
    },
  });
});
afterEach(() => {
  cleanup();
  resetCommandRegistry();
  resetRowSources();
  vi.unstubAllGlobals();
});

const surfaces: Array<[string, () => Promise<void>]> = [
  [
    "the picture grid's selection bar",
    async () => {
      render(<SelectionBar runId={RUN} rows={[later]} patchRows={() => () => {}} onClear={() => {}} />);
      fireEvent.click(screen.getByRole("button", { name: "제외" }));
      await screen.findByText(/처리했습니다/);
    },
  ],
  [
    "the report page's 관련 있음 → 보고서에 포함",
    async () => {
      board.rows = [relevant];
      const { result } = renderHook(() => useReportChecklist(RUN), { wrapper: queryWrapper().wrapper });
      await result.current.includeRelevant();
    },
  ],
  [
    "the viewer menu's 보고서 포함",
    async () => {
      await applyMark(targetOf(later), "include-in-report", later);
    },
  ],
  [
    "a pressed viewer verdict pressed again",
    async () => {
      const { result } = renderHook(() => useRowVerdicts(targetOf(relevant), relevant, "k"));
      await result.current.unmark("relevant");
    },
  ],
];

it.each(surfaces)("Z after %s undoes that mark, not the verdict before it", async (_name, mark) => {
  await runCommand("review.mark.relevant");
  await mark();
  await waitFor(() => expect(bodies).toHaveLength(2));
  await runCommand("review.undo");
  expect(bodies).toHaveLength(3);
  expect(bodies[2]?.targets).toEqual(bodies[1]?.targets);
  expect(bodies[2]?.targets).not.toEqual(bodies[0]?.targets);
});
