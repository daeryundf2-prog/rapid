import * as fc from "fast-check";
import { expect, it, vi } from "vitest";
import { ANNOUNCE_DEBOUNCE_MS, getAnnouncerSnapshot, resetAnnouncer } from "../a11y/announcer";
import { connectGridToShell } from "../app/gridBridge";
import { useGridLocalStore } from "../features/grid/adapter";
import { makeRef, makeRow } from "../features/grid/columns/common";
import { installFetch, quickJsonResponse, resetGridStore } from "../features/grid/testSupport";
import { cursorChosen } from "../features/review/judgeCursor";
import { registerRowSource } from "../features/review/rowSource";
import { resetAppStore, useAppStore } from "../state/store";
import { registerCommands, runCommand } from "./registry";
import { reviewCommands } from "./review";
import { CHOOSE_ROW_REASON, reviewScope, useVerdictPrefs, useVerdictUndo } from "./verdict";

const labels = { relevant: "관련 있음", excluded: "제외", bookmark: "북마크", "needs-review": "재검토" };
type Verdict = keyof typeof labels;
const verdict = fc.constantFrom<Verdict>("relevant", "needs-review", "excluded", "bookmark");
const action = fc.oneof(
  fc.record({ kind: fc.constant("select" as const), slots: fc.subarray([0, 1, 2]) }),
  fc.record({ kind: fc.constant("scope" as const), index: fc.integer({ min: 0, max: 1 }) }),
  fc.record({ kind: fc.constant("mark" as const), verdict }),
  fc.record({ kind: fc.constant("undo" as const) }),
  fc.record({ kind: fc.constant("choose" as const) }),
);

type TraceStep = typeof action extends fc.Arbitrary<infer Step> ? Step : never;

async function checkTrace(actions: TraceStep[]) {
  resetAppStore({ route: { runId: "synthetic", collection: "timeline", tz: "utc" } });
  resetGridStore();
  resetAnnouncer();
  useVerdictPrefs.getState().setAdvance("stay");
  useVerdictUndo.getState().clear();
  const disconnect = connectGridToShell();
  const unregister = registerCommands(reviewCommands(null));
  let rows = Array.from({ length: 6 }, (_, i) =>
    makeRow(
      makeRef("timeline", `/events/${i}`),
      { title: `event ${i}`, tags: [`tag-${i}`] },
      i % 3 === 1 ? {} : { includeInReport: i % 3 === 0 },
    ),
  );
  let expected = structuredClone(rows);
  const history: { before: typeof expected; result: string }[] = [];
  let scope = 0;
  let selected: string[] = [];
  let resting = false;
  let announcement = "";
  const visible = () => rows.slice(scope * 3, scope * 3 + 3);
  const grid = useGridLocalStore.getState();
  grid.enterSelectionScope(String(scope));
  const unregisterSource = registerRowSource({
    getSelectedRows: () => rows.filter((row) => useGridLocalStore.getState().selectedKeys.has(row.rowKey)),
    getFocusedRow: () => visible()[0],
    isShown: (key) => visible().some((row) => row.rowKey === key),
    patchRows: (keys, patch) => {
      const previous = rows;
      rows = rows.map((row) => (keys.includes(row.rowKey) ? patch(row) : row));
      return () => {
        rows = previous;
      };
    },
  });
  const persisted = new Map(
    rows.map((row) => [
      row.ref.locator,
      {
        status: "unreviewed",
        tags: [...row.tags],
        included: row.fields.includeInReport === true,
      },
    ]),
  );
  const calls = installFetch({
    "/case-db/ensure": () => quickJsonResponse({ database: "synthetic.db", case_id: "synthetic" }),
    "/case-db/review-batch": (_url, init) => {
      const body = JSON.parse(String(init?.body)) as {
        targets: { locator: string }[];
        status?: string;
        include_in_report?: boolean;
        tags?: string[];
        add_tags?: string[];
      };
      for (const { locator } of body.targets) {
        const mark = persisted.get(locator);
        if (!mark) throw new Error("Unknown synthetic locator");
        if (body.status !== undefined) mark.status = body.status;
        if (body.include_in_report !== undefined) mark.included = body.include_in_report;
        if (body.tags !== undefined) mark.tags = [...body.tags];
        if (body.add_tags !== undefined) mark.tags = [...new Set([...mark.tags, ...body.add_tags])];
      }
      return quickJsonResponse({ ok: true });
    },
  });
  try {
    for (const step of actions) {
      if (step.kind === "select") {
        if (selected.length > 0) resting = step.slots.length === 0;
        selected = step.slots.map((i) => `timeline:/events/${3 * scope + i}`);
        grid.select(selected);
      } else if (step.kind === "scope") {
        if (scope !== step.index) {
          selected = [];
          resting = false;
        }
        scope = step.index;
        grid.enterSelectionScope(String(scope));
      } else if (step.kind === "choose") {
        cursorChosen();
        resting = false;
      } else if (step.kind === "mark" && resting && selected.length === 0) {
        const sent = calls.length;
        expect(await runCommand(`review.mark.${step.verdict}`, { silentWhenDisabled: true })).toMatchObject({
          ok: false,
          reason: CHOOSE_ROW_REASON,
        });
        expect(calls).toHaveLength(sent);
      } else if (step.kind === "mark") {
        const targets = selected.length > 0 ? selected : [`timeline:/events/${scope * 3}`];
        expect(reviewScope().rows.map((row) => row.rowKey)).toEqual(targets);
        const result = `${labels[step.verdict]} ${targets.length}건`;
        history.push({ before: structuredClone(expected), result });
        if (history.length > 20) history.shift();
        expected = expected.map((row) => {
          if (!targets.includes(row.rowKey)) return row;
          if (step.verdict === "bookmark") return { ...row, tags: [...new Set([...row.tags, "북마크"])] };
          if (step.verdict === "excluded")
            return { ...row, reviewStatus: step.verdict, fields: { ...row.fields, includeInReport: false } };
          return { ...row, reviewStatus: step.verdict };
        });
        expect(await runCommand(`review.mark.${step.verdict}`)).toEqual({ ok: true });
        const last = calls.at(-1);
        expect(last?.url).toBe("/api/case-db/review-batch");
        expect(last?.body).toMatchObject({
          targets: targets.map((key) => ({ locator: key.slice("timeline:".length) })),
        });
        announcement = `${result} · Z 되돌리기`;
      } else {
        const previous = history.pop();
        const result = await runCommand("review.undo", { silentWhenDisabled: true });
        expect(result.ok).toBe(Boolean(previous));
        if (previous) {
          expected = previous.before;
          announcement = `되돌림: ${previous.result}`;
        }
      }
      expect(useAppStore.getState().selectedRowKeys).toEqual(selected);
      expect(
        [...useGridLocalStore.getState().selectedKeys].every((key) =>
          visible().some((row) => row.rowKey === key),
        ),
      ).toBe(true);
      expect(rows).toStrictEqual(expected);
      for (const row of expected) {
        expect(persisted.get(row.ref.locator)).toEqual({
          status: row.reviewStatus ?? "unreviewed",
          tags: row.tags,
          included: row.fields.includeInReport === true,
        });
      }
      expect(useVerdictUndo.getState().entries).toHaveLength(history.length);
      vi.advanceTimersByTime(ANNOUNCE_DEBOUNCE_MS.polite);
      expect(getAnnouncerSnapshot().polite.trim()).toBe(announcement);
    }
  } finally {
    unregisterSource();
    unregister();
    disconnect();
    useVerdictUndo.getState().clear();
    resetAnnouncer();
    vi.unstubAllGlobals();
  }
}

it("keeps grid selection, verdict targets, restored rows and spoken counts in agreement", async () => {
  vi.useFakeTimers();
  try {
    await fc.assert(fc.asyncProperty(fc.array(action, { minLength: 1, maxLength: 28 }), checkTrace), {
      seed: 3297,
      numRuns: 65,
      examples: [
        [
          [
            { kind: "select", slots: [0, 1] },
            { kind: "mark", verdict: "excluded" },
            { kind: "scope", index: 1 },
            { kind: "mark", verdict: "bookmark" },
            { kind: "undo" },
            { kind: "undo" },
          ],
        ],
      ],
    });
  } finally {
    vi.useRealTimers();
  }
});

it("undoes the newest twenty batches and evicts the oldest", async () => {
  vi.useFakeTimers();
  try {
    const steps: TraceStep[] = [];
    for (let i = 0; i < 21; i++) {
      steps.push({ kind: "mark", verdict: i % 2 === 0 ? "relevant" : "needs-review" });
    }
    for (let i = 0; i < 21; i++) steps.push({ kind: "undo" });
    await checkTrace(steps);
  } finally {
    vi.useRealTimers();
  }
});
