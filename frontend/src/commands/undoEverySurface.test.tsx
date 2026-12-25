/** WHY: verdict undo: Z takes back the last mark, wherever it was made: a mark Z did not know made it undo an older one. */
import type { QueryClient } from "@tanstack/react-query";
import { cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../contracts/collection";
import { makeRef, makeRow } from "../features/grid/columns/common";
import { resetCaseDbHandles } from "../features/grid/reviewActions";
import { installFetch, jsonResponse, queryWrapper } from "../features/grid/testSupport";
import { propagateTagsByHash } from "../features/review/gridTools";
import { resetMarkVersions } from "../features/review/markVersions";
import { registerRowSource, resetRowSources } from "../features/review/rowSource";
import { resetCaseTagStore } from "../features/review/tagStore";
import {
  ANSWER_LOST_UNDO_REASON,
  NOT_SAVED_UNDO_REASON,
  PROPAGATED_UNDO_REASON,
  recordRemoteMark,
  resetUndoLog,
  UNKNOWN_STATE_UNDO_REASON,
} from "../features/review/undoLog";
import { useReportChecklist } from "../features/stages/useReportChecklist";
import { applyMark } from "../features/viewer/citation";
import { useRowVerdicts } from "../features/viewer/useRowVerdicts";
import { SelectionBar } from "../features/views/SelectionBar";
import { resetAppStore, useAppStore } from "../state/store";
import { registerCommands, resetCommandRegistry, runCommand } from "./registry";
import { reviewCommands } from "./review";
import { useVerdictPrefs } from "./verdict";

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
/** WHY: verdict undo: Set: the review write waits for it before it answers. */
let gate: Promise<unknown> | null;
let failing: boolean;
let tagsExist: boolean;

beforeEach(() => {
  resetCommandRegistry();
  resetRowSources();
  resetCaseDbHandles();
  resetMarkVersions();
  resetUndoLog();
  useVerdictPrefs.getState().setAdvance("stay");
  resetAppStore({ route: { runId: RUN, collection: "files", tz: "utc" } });
  registerRowSource({ getSelectedRows: () => [], getFocusedRow: () => earlier });
  registerCommands(reviewCommands(null));
  bodies = [];
  gate = null;
  failing = false;
  tagsExist = true;
  resetCaseTagStore();
  installFetch({
    "/case-db/ensure": () => jsonResponse({ database: "/d.db", case_id: "c" }),
    "/review-counts": () => jsonResponse({ case_id: "c", exists: tagsExist }),
    "/tags": () => jsonResponse({ exists: true, tags: [{ id: 9, name: "의심", shortcut: 9, kind: "user" }] }),
    "/case-db/review-batch": async (_url, init) => {
      bodies.push(JSON.parse(String(init?.body)) as Body);
      await gate;
      if (failing) return jsonResponse({ detail: "디스크 오류" }, 500);
      return jsonResponse({ updated_count: 1, applied_count: 1, targets: [], marks: [] });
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
  [
    "a digit key without a case tag (우선순위)",
    async () => {
      tagsExist = false;
      useAppStore.getState().setViewerTarget(targetOf(later), { row: later });
      expect(await runCommand("review.priority.1")).toEqual({ ok: true });
    },
  ],
  [
    "a digit key with a case tag",
    async () => {
      useAppStore.getState().setViewerTarget(targetOf(later), { row: later });
      expect(await runCommand("review.tagKey.9")).toEqual({ ok: true });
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

const blockedMarks: Array<[string, () => Promise<unknown>, string]> = [
  [
    "a mark in a viewer opened without a list row",
    () => applyMark(targetOf(later), "include-in-report", null),
    UNKNOWN_STATE_UNDO_REASON,
  ],
  [
    "a pressed verdict cleared there",
    async () => {
      const { result } = renderHook(() => useRowVerdicts(targetOf(later), null, "k"));
      await result.current.unmark("relevant");
    },
    UNKNOWN_STATE_UNDO_REASON,
  ],
  [
    "a tag spread to every row of the same hash",
    () => propagateTagsByHash(RUN, [{ ...later, tags: ["의심"] }]),
    PROPAGATED_UNDO_REASON,
  ],
];

it.each(blockedMarks)(
  "Z after %s says it cannot, and leaves the verdict before it",
  async (_n, mark, reason) => {
    await runCommand("review.mark.relevant");
    await mark();
    expect(bodies).toHaveLength(2);
    await runCommand("review.undo");
    expect(bodies).toHaveLength(2);
    expect(useAppStore.getState().notice?.text).toBe(reason);
    // WHY: verdict undo: The next Z goes on to the verdict before it.
    await runCommand("review.undo");
    expect(bodies[2]?.targets).toEqual(bodies[0]?.targets);
  },
);

describe("Z while a mark is still being saved", () => {
  const pressWhileSaving = async () => {
    await runCommand("review.mark.relevant");
    let answer = () => {};
    gate = new Promise<void>((resolve) => {
      answer = resolve;
    });
    const mark = applyMark(targetOf(later), "include-in-report", later).catch(() => undefined);
    await waitFor(() => expect(bodies).toHaveLength(2));
    const undo = runCommand("review.undo");
    return { mark, undo, answer };
  };

  it("waits for it and takes it back", async () => {
    const { mark, undo, answer } = await pressWhileSaving();
    answer();
    await mark;
    await undo;
    expect(bodies[2]?.targets).toEqual(bodies[1]?.targets);
  });

  it("leaves the verdict before it alone when that mark was not saved", async () => {
    const { mark, undo, answer } = await pressWhileSaving();
    failing = true;
    answer();
    await mark;
    expect(await undo).toMatchObject({ ok: false, reason: expect.stringContaining(NOT_SAVED_UNDO_REASON) });
    expect(bodies).toHaveLength(2);
  });

  it("works for the first mark of a case too", async () => {
    let answer = () => {};
    gate = new Promise<void>((resolve) => {
      answer = resolve;
    });
    const mark = applyMark(targetOf(later), "include-in-report", later);
    const undo = runCommand("review.undo");
    answer();
    await mark;
    expect(await undo).toEqual({ ok: true });
    expect(bodies[1]).toMatchObject({ include_in_report: false });
  });

  it("waits for a mark the separate viewer window is saving", async () => {
    await runCommand("review.mark.relevant");
    const answer = recordRemoteMark(RUN);
    const undo = runCommand("review.undo");
    answer({
      runId: RUN,
      action: "include-in-report",
      label: "보고서 포함",
      before: [later],
      after: [later],
      focusKey: null,
    });
    await undo;
    expect(bodies[1]?.targets).toMatchObject([{ locator: later.ref.locator }]);
  });
});

it("Z after two marks on a row the list has not reloaded puts back the first mark, not the state before both", async () => {
  await applyMark(targetOf(later), "include-in-report", later);
  await applyMark(targetOf(later), "relevant", later);
  const { result } = renderHook(() => useRowVerdicts(targetOf(later), later, "k"));
  await result.current.unmark("include-in-report");
  await runCommand("review.undo");
  expect(bodies[3]).toMatchObject({ include_in_report: true });
  await runCommand("review.undo");
  expect(bodies[4]).toMatchObject({ status: "unreviewed" });
  await runCommand("review.undo");
  expect(bodies[5]).toMatchObject({ include_in_report: false });
});

/** WHY: verdict undo: Requests held until the test answers them, oldest first. */
function hold() {
  const held: Array<(ok: boolean) => void> = [];
  installFetch({
    "/case-db/ensure": () => jsonResponse({ database: "/d.db", case_id: "c" }),
    "/case-db/review-batch": (_url, init) => {
      bodies.push(JSON.parse(String(init?.body)) as Body);
      return new Promise<Response>((resolve) => {
        held.push((ok) =>
          resolve(ok ? jsonResponse({ updated_count: 1, targets: [], marks: [] }) : jsonResponse({}, 500)),
        );
      });
    },
  });
  /** WHY: verdict undo: Answer request `n` (0-based, in the order they were sent). */
  return async (n: number, ok = true) => {
    await waitFor(() => expect(held.length).toBeGreaterThan(n));
    held[n]?.(ok);
  };
}
const locators = () => bodies.map((body) => body.targets[0]?.locator);

describe("the order keys were pressed in", () => {
  it("a verdict after Z is saved while the list still reloads", async () => {
    const client = { invalidateQueries: vi.fn(async () => {}) };
    resetCommandRegistry();
    registerCommands(reviewCommands(client as unknown as QueryClient));
    await runCommand("review.mark.relevant");
    client.invalidateQueries.mockImplementation(() => new Promise<never>(() => {}));
    void runCommand("review.undo");
    await waitFor(() => expect(client.invalidateQueries).toHaveBeenCalledTimes(2));
    await applyMark(targetOf(later), "include-in-report", later);
    expect(bodies).toHaveLength(3);
  });

  it("a Z that waited until another case was opened leaves that case's list alone", async () => {
    const answer = hold();
    const mark = applyMark(targetOf(later), "include-in-report", later);
    const undo = runCommand("review.undo");
    resetAppStore({ route: { runId: "run-other", collection: "files", tz: "utc" } });
    const patchRows = vi.fn(() => () => {});
    const moveFocus = vi.fn(() => "moved" as const);
    registerRowSource({ getSelectedRows: () => [], patchRows, moveFocus });
    await answer(0);
    await mark;
    await answer(1);
    expect(await undo).toEqual({ ok: true });
    expect(bodies[1]).toMatchObject({ case_id: "c", include_in_report: false });
    expect(patchRows).not.toHaveBeenCalled();
    expect(moveFocus).not.toHaveBeenCalled();
  });

  it("Z right after a digit key takes the tag back, also while the tags still load", async () => {
    await runCommand("review.mark.relevant");
    useAppStore.getState().setViewerTarget(targetOf(later), { row: later });
    const digit = runCommand("review.tagKey.9");
    const undo = runCommand("review.undo");
    expect(await digit).toEqual({ ok: true });
    expect(await undo).toEqual({ ok: true });
    expect(locators()).toEqual(["/candidates/1", "/candidates/2", "/candidates/2"]);
    expect(bodies[2]).toMatchObject({ tags: [] });
  });

  it("Z after the viewer window closed in the middle of a save says it is not known, and stops there", async () => {
    await runCommand("review.mark.relevant");
    recordRemoteMark(RUN)();
    await runCommand("review.undo");
    expect(useAppStore.getState().notice?.text).toBe(ANSWER_LOST_UNDO_REASON);
    expect(bodies).toHaveLength(1);
  });

  it("two Zs on two marks being saved never reach the verdict before them when one is not saved", async () => {
    const answer = hold();
    const first = runCommand("review.mark.relevant");
    await answer(0);
    await first;
    const marks = [later, fileRow(3)].map((row) =>
      applyMark(targetOf(row), "include-in-report", row).catch(() => undefined),
    );
    const undos = [runCommand("review.undo"), runCommand("review.undo")];
    await answer(1, false);
    await answer(2);
    await answer(3);
    await Promise.all(marks);
    expect((await Promise.all(undos)).map((result) => result.ok)).toEqual([true, false]);
    expect(locators()).toEqual(["/candidates/1", "/candidates/2", "/candidates/3", "/candidates/3"]);
  });

  it("Z never writes a verdict that was only drawn and not saved", async () => {
    const answer = hold();
    const drawn = fileRow(2, { reviewStatus: "relevant" });
    const first = applyMark(targetOf(later), "relevant", later).catch(() => undefined);
    const second = applyMark(targetOf(drawn), "excluded", drawn);
    await answer(0, false);
    await answer(1);
    await Promise.all([first, second]);
    const undo = runCommand("review.undo");
    await answer(2);
    await undo;
    expect(bodies[2]).toMatchObject({ status: "unreviewed" });
  });

  it("a Z waiting for an older mark stops when the newer one could not be put back", async () => {
    const answer = hold();
    const first = applyMark(targetOf(earlier), "relevant", earlier);
    const second = applyMark(targetOf(later), "relevant", later);
    const undos = [runCommand("review.undo"), runCommand("review.undo")];
    await answer(0);
    await answer(1);
    await answer(2, false);
    await Promise.all([first, second]);
    expect((await Promise.all(undos)).map((result) => result.ok)).toEqual([false, false]);
    expect(bodies).toHaveLength(3);
  });
});
