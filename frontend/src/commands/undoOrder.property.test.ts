/**
 * Marks, Z, answers (saved / refused), reloads, case switches and the viewer window in any order,
 * against a plain model: one queue of presses, one stack per case, and what the server stores.
 */
import * as fc from "fast-check";
import { afterEach, expect, it, vi } from "vitest";
import type { GridRow } from "../contracts/collection";
import { makeRef, makeRow } from "../features/grid/columns/common";
import {
  applyReviewAction,
  optimisticPatch,
  resetCaseDbHandles,
  storedStatusOf,
} from "../features/grid/reviewActions";
import { installFetch, quickJsonResponse } from "../features/grid/testSupport";
import { noteWrittenMarks, resetMarkVersions, reviewKey } from "../features/review/markVersions";
import { registerRowSource, resetRowSources } from "../features/review/rowSource";
import { recordRemoteMark, resetUndoLog, type UndoEntry } from "../features/review/undoLog";
import { resetAppStore } from "../state/store";
import { registerCommands, resetCommandRegistry, runCommand } from "./registry";
import { reviewCommands } from "./review";
import { useVerdictPrefs } from "./verdict";

afterEach(() => {
  resetCommandRegistry();
  resetRowSources();
  resetUndoLog();
  vi.unstubAllGlobals();
});

const RUNS = ["case-a", "case-b"] as const;
type Run = (typeof RUNS)[number];
const ACTIONS = ["relevant", "excluded", "include-in-report", "bookmark"] as const;
type Action = (typeof ACTIONS)[number];
interface Stored {
  status: string;
  report: boolean;
  tags: string[];
}
type Cells = Record<string, Stored>;

const step = fc.oneof(
  {
    weight: 5,
    arbitrary: fc.record({
      kind: fc.constant("mark" as const),
      row: fc.nat(1),
      action: fc.constantFrom(...ACTIONS),
    }),
  },
  { weight: 4, arbitrary: fc.record({ kind: fc.constant("undo" as const) }) },
  {
    weight: 6,
    arbitrary: fc.record({
      kind: fc.constant("answer" as const),
      ok: fc.oneof(fc.constant(true), fc.boolean()),
    }),
  },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("switch" as const) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("reload" as const) }) },
  {
    weight: 1,
    arbitrary: fc.record({
      kind: fc.constant("window" as const),
      end: fc.constantFrom("saved", "refused", "closed"),
    }),
  },
);
type Step = typeof step extends fc.Arbitrary<infer S> ? S : never;

// --- the model -----------------------------------------------------------------

function marked(cell: Stored, action: Action): Stored {
  if (action === "bookmark") return { ...cell, tags: [...new Set([...cell.tags, "북마크"])] };
  if (action === "include-in-report") return { ...cell, report: true };
  return { ...cell, status: action, report: action === "excluded" ? false : cell.report };
}
function putBack(cell: Stored, before: Stored, action: Action): Stored {
  if (action === "bookmark") return { ...cell, tags: before.tags };
  if (action === "include-in-report") return { ...cell, report: before.report };
  return { ...cell, status: before.status, report: action === "excluded" ? before.report : cell.report };
}

interface Mark {
  run: Run;
  row: string;
  action: Action;
  state: "saving" | "saved" | "not saved" | "unknown" | "undone";
  before?: Stored;
  claimed: boolean;
}
type Job = { mark: Mark } | { undo: Mark };

class Model {
  cells = Object.fromEntries(RUNS.map((run) => [run, {} as Cells])) as Record<Run, Cells>;
  marks: Mark[] = [];
  queue: Job[] = [];
  cell(mark: Mark): Stored {
    return this.cells[mark.run][mark.row] ?? { status: "unreviewed", report: false, tags: [] };
  }
  reachable(run: Run): Mark | undefined {
    return this.marks
      .filter((m) => m.run === run && !m.claimed && m.state !== "not saved" && m.state !== "undone")
      .at(-1);
  }
  /** Jobs that end without a request leave the queue; the first that sends one stays at its head. */
  settle(): void {
    for (let job = this.queue[0]; job; job = this.queue[0]) {
      if ("mark" in job) return;
      const mark = job.undo;
      const later = this.marks.slice(this.marks.indexOf(mark) + 1);
      const blocked = later.some((m) => m.run === mark.run && (m.state === "saved" || m.state === "unknown"));
      if (mark.state === "saved" && !blocked) return;
      if (mark.state === "unknown" && !blocked) mark.state = "undone";
      mark.claimed = false;
      this.queue.shift();
    }
  }
  answer(ok: boolean): void {
    const job = this.queue.shift();
    if (!job) return;
    const mark = "mark" in job ? job.mark : job.undo;
    if ("mark" in job) {
      mark.state = ok ? "saved" : "not saved";
      mark.before = this.cell(mark);
      if (ok) this.cells[mark.run][mark.row] = marked(mark.before, mark.action);
    } else {
      mark.claimed = false;
      if (ok) {
        this.cells[mark.run][mark.row] = putBack(this.cell(mark), mark.before as Stored, mark.action);
        mark.state = "undone";
      }
    }
    this.settle();
  }
}

// --- the console ------------------------------------------------------------------

const flush = async () => {
  for (let i = 0; i < 4; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
};

async function check(steps: Step[]): Promise<void> {
  resetCommandRegistry();
  resetRowSources();
  resetCaseDbHandles();
  resetMarkVersions();
  resetUndoLog();
  useVerdictPrefs.getState().setAdvance("stay");
  registerCommands(reviewCommands(null));

  const model = new Model();
  const server = Object.fromEntries(RUNS.map((run) => [run, {} as Cells])) as Record<Run, Cells>;
  const versions = new Map<string, number>();
  const held: Array<(ok: boolean) => void> = [];
  const stale: string[] = [];
  let sent = 0;
  installFetch({
    "/case-db/ensure": (_url, init) => {
      const run = RUNS.find((id) => `${_url.pathname}${String(init?.body)}`.includes(id));
      return quickJsonResponse({ database: "x.db", case_id: run });
    },
    "/case-db/review-batch": (_url, init) => {
      const body = JSON.parse(String(init?.body)) as {
        case_id: Run;
        targets: Array<{ locator: string; expected_version?: number }>;
        status?: string;
        include_in_report?: boolean;
        tags?: string[];
        add_tags?: string[];
      };
      sent += 1;
      return new Promise<Response>((resolve) => {
        held.push((ok) => {
          if (!ok) return resolve(quickJsonResponse({ detail: "no" }, 500));
          const locator = body.targets[0]?.locator ?? "";
          const id = `${body.case_id}|${locator}`;
          const previous = versions.get(id) ?? 0;
          if ((body.targets[0]?.expected_version ?? previous) !== previous) stale.push(id);
          versions.set(id, previous + 1);
          const cell = server[body.case_id][locator] ?? { status: "unreviewed", report: false, tags: [] };
          server[body.case_id][locator] = {
            status: body.status ?? cell.status,
            report: body.include_in_report ?? cell.report,
            tags: body.tags ?? [...new Set([...cell.tags, ...(body.add_tags ?? [])])],
          };
          resolve(
            quickJsonResponse({
              updated_count: 1,
              targets: [],
              marks: [
                {
                  target_type: "file",
                  target_id: id,
                  collection: "files",
                  kind: "",
                  locator,
                  version: previous + 1,
                  previous_version: previous,
                },
              ],
            }),
          );
        });
      });
    },
  });

  // The list on screen: rows as last loaded, plus what was drawn on them since.
  let open: Run = "case-a";
  let drawnUndos = 0;
  let base: GridRow[] = [];
  let drawn: Array<{ key: string; patch: (row: GridRow) => GridRow }> = [];
  const load = () => {
    drawn = [];
    base = [0, 1].map((n) => {
      const locator = `/candidates/${n}`;
      const cell = server[open][locator];
      const row = makeRow(
        makeRef("files", locator),
        { title: locator, sourcePath: "C:/x" },
        { pointer: locator },
      );
      const shown = cell?.status === "unreviewed" ? (cell.report ? "include-in-report" : null) : cell?.status;
      return {
        ...row,
        reviewStatus: (shown ?? null) as GridRow["reviewStatus"],
        tags: [...(cell?.tags ?? [])],
        fields: {
          ...row.fields,
          includeInReport: cell?.report ?? false,
          markVersion: versions.get(`${open}|${locator}`) ?? 0,
        },
      };
    });
  };
  const draw = (keys: string[], patch: (row: GridRow) => GridRow) => {
    const added = keys.map((key) => ({ key, patch }));
    drawn = [...drawn, ...added];
    return () => {
      drawn = drawn.filter((item) => !added.includes(item));
    };
  };
  const shownRow = (n: number) =>
    drawn
      .filter((item) => item.key === base[n]?.rowKey)
      .reduce((row, item) => item.patch(row), base[n] as GridRow);
  registerRowSource({
    getSelectedRows: () => [],
    patchRows: (keys, patch) => {
      drawnUndos += 1;
      return draw(keys, patch);
    },
  });
  const show = (run: Run) => {
    open = run;
    resetAppStore({ route: { runId: run, collection: "files", tz: "utc" } });
    load();
  };
  show("case-a");

  let expectedDrawn = 0;
  let expectedSent = 0;
  let counted: Job | undefined;
  /** A job reaches the head of the queue: its request goes out, and an undo is drawn on its own case only. */
  const headSent = () => {
    const head = model.queue[0];
    if (!head || head === counted) return;
    counted = head;
    expectedSent += 1;
    if ("undo" in head && head.undo.run === open) expectedDrawn += 1;
  };
  const answer = async (ok: boolean) => {
    if (model.queue.length === 0) return;
    held.shift()?.(ok);
    model.answer(ok);
    headSent();
    await flush();
  };

  const run = async (current: Step) => {
    if (current.kind === "mark") {
      const row = shownRow(current.row);
      const mark: Mark = {
        run: open,
        row: row.ref.locator,
        action: current.action,
        state: "saving",
        claimed: false,
      };
      model.marks.push(mark);
      model.queue.push({ mark });
      const undraw = draw([row.rowKey], optimisticPatch(current.action));
      void applyReviewAction(open, [row], current.action).catch(undraw);
    } else if (current.kind === "undo") {
      const mark = model.reachable(open);
      if (mark) {
        mark.claimed = true;
        model.queue.push({ undo: mark });
        model.settle();
      }
      void runCommand("review.undo", { silentWhenDisabled: true });
    } else if (current.kind === "answer") {
      await answer(current.ok);
    } else if (current.kind === "switch") {
      show(open === "case-a" ? "case-b" : "case-a");
    } else if (current.kind === "reload") {
      load();
    } else if (model.queue.length === 0) {
      // The viewer window marks row 0 and answers, or goes away; nothing else is in flight here.
      const row = shownRow(0);
      const settle = recordRemoteMark(open);
      const mark: Mark = {
        run: open,
        row: row.ref.locator,
        action: "relevant",
        state: "saving",
        claimed: false,
      };
      model.marks.push(mark);
      if (current.end === "saved") {
        mark.state = "saved";
        mark.before = model.cell(mark);
        const id = `${open}|${mark.row}`;
        for (const cells of [model.cells, server]) cells[open][mark.row] = marked(mark.before, "relevant");
        const from = versions.get(id) ?? 0;
        versions.set(id, from + 1);
        noteWrittenMarks(open, [
          {
            target_type: "file",
            target_id: id,
            previous_version: from,
            version: from + 1,
            locatorKey: reviewKey("files", "", mark.row),
          },
        ]);
        const cell = mark.before;
        const before: GridRow = {
          ...row,
          reviewStatus: (cell.status === "unreviewed"
            ? cell.report
              ? "include-in-report"
              : null
            : cell.status) as GridRow["reviewStatus"],
          tags: cell.tags,
          fields: { ...row.fields, includeInReport: cell.report },
        };
        const entry: UndoEntry = {
          runId: open,
          action: "relevant",
          label: "관련 있음",
          before: [before],
          after: [optimisticPatch("relevant")(before)],
          written: [versions.get(id)],
          focusKey: null,
        };
        settle(entry);
      } else {
        mark.state = current.end === "refused" ? "not saved" : "unknown";
        settle(current.end === "refused" ? null : undefined);
      }
    }
    headSent();
    await flush();
  };

  for (const current of steps) {
    await run(current);
    expect(server).toEqual(model.cells);
    expect(sent).toBe(expectedSent);
    expect(drawnUndos).toBe(expectedDrawn);
  }
  while (model.queue.length > 0) await answer(true);
  expect(sent).toBe(expectedSent);
  expect(server).toEqual(model.cells);
  expect(stale).toEqual([]);
  // Then Z until nothing is left: every mark that can be put back is.
  for (const id of RUNS) {
    show(id);
    while (model.reachable(id)) {
      await run({ kind: "undo" });
      await answer(true);
    }
    expect(server).toEqual(model.cells);
    for (const cell of Object.values(server[id]))
      if (!model.marks.some((mark) => mark.run === id && mark.state === "unknown"))
        expect(storedStatusOf({ reviewStatus: cell.status } as GridRow)).toBe("unreviewed");
  }
}

it("in any order, Z puts back exactly the mark it was pressed for", async () => {
  await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 3, maxLength: 18 }), check), {
    numRuns: 120,
    seed: 20261225,
  });
}, 60_000);
