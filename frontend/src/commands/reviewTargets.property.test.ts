import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ViewerTarget } from "../contracts/viewer";
import { resetCaseDbHandles } from "../features/grid/reviewActions";
import { deferred, installFetch, jsonResponse } from "../features/grid/testSupport";
import { listRow } from "../features/review/listedRow.testSupport";
import { registerRowSource, resetRowSources } from "../features/review/rowSource";
import { resetTagKeyFlights } from "../features/review/tagKeys";
import { resetCaseTagStore } from "../features/review/tagStore";
import { targetAsGridRow } from "../features/viewer/reviewTarget";
import { resetAppStore, useAppStore } from "../state/store";
import { registerCommands, resetCommandRegistry, runCommand } from "./registry";
import { reviewCommands } from "./review";
import { useVerdictUndo } from "./verdict";

const actions = ["relevant", "excluded", "needs-review", "bookmark"];
const handle = { database: "sample.db", case_id: "sample" };
function generator(defaultSeed: number) {
  let seed = Number(process.env.RAPIDTRIAGE_PROPERTY_SEED ?? defaultSeed);
  return (limit: number) => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return Math.floor((seed / 2 ** 32) * limit);
  };
}

function target(id: number): ViewerTarget {
  return {
    runId: "run-1",
    sourcePath: `sample/${id}.txt`,
    ref: { collection: "files", locator: `/candidates/${id}` },
  };
}

function selection(draw: (n: number) => number, state: "visible" | "filtered" | "unloaded") {
  const first = draw(1000);
  const rows = Array.from({ length: 2 + draw(9) }, (_, index) => targetAsGridRow(target(first + index)));
  const loaded = state === "unloaded" ? [] : rows.filter((_, index) => index === 0 || draw(4) !== 0);
  const visible = loaded.filter((_, index) => state === "visible" && (index === 0 || draw(3) !== 0));
  const shown = new Set(visible.map((r) => r.rowKey));
  resetRowSources();
  registerRowSource({
    getFocusedRow: () => undefined,
    getSelectedRows: () => loaded,
    isShown: (key) => shown.has(key),
  });
  useAppStore.getState().setViewerTarget(target(first + rows.length), { syncUrl: false });
  useAppStore.getState().setSelectedRows(rows.map((r) => r.rowKey));
  return visible.map((row) => row.ref);
}

beforeEach(() => {
  vi.useFakeTimers();
  resetAppStore({ route: { runId: "run-1", collection: "files" } });
  registerCommands(reviewCommands(null));
});

afterEach(() => {
  resetRowSources();
  resetCommandRegistry();
  resetCaseDbHandles();
  resetCaseTagStore();
  resetTagKeyFlights();
  useVerdictUndo.getState().clear();
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("a verdict writes exactly the loaded and visible part of the selection", async () => {
  const draw = generator(165);
  for (let i = 0; i < 24; i += 1) {
    const expected = selection(draw, "visible");
    const calls = installFetch({
      "/case-db/ensure": () => jsonResponse(handle),
      "/review-batch": () => jsonResponse({ ok: true }),
    });
    expect(await runCommand(`review.mark.${actions[i % actions.length]}`)).toEqual({ ok: true });
    const writes = calls.filter((call) => call.url.endsWith("/review-batch"));
    expect(writes.map((call) => call.body)).toMatchObject([{ targets: expected }]);
  }
});

it.each(["filtered", "unloaded"] as const)(
  "PR #165 blocks verdicts and tag writes when all selected rows are %s",
  async (state) => {
    const draw = generator(166);
    const calls = installFetch({});
    for (let i = 0; i < 12; i += 1) {
      selection(draw, state);
      for (const id of [
        ...actions.map((action) => `review.mark.${action}`),
        `review.priority.${1 + draw(5)}`,
      ]) {
        expect((await runCommand(id)).ok).toBe(false);
      }
    }
    expect(calls).toHaveLength(0);
  },
);

it("PR #165 keeps the pressed row through a delayed name or ID tag lookup and cursor moves", async () => {
  const draw = generator(167);
  for (let i = 0; i < 16; i += 1) {
    resetCaseTagStore();
    const start = draw(1000);
    const digit = 1 + draw(5);
    const id = 10 + draw(100);
    const bound = i % 2 === 0;
    const { promise: waiting, resolve: release } = deferred<Response>();
    const calls = installFetch({
      "/review-counts": () => waiting,
      "/tags": () => jsonResponse({ exists: true, tags: [{ id, name: "sample tag", shortcut: digit }] }),
      "/case-db/ensure": () => jsonResponse(handle),
      "/review-batch": () => jsonResponse({ ok: true, marks: [] }),
    });
    const list = listRow(targetAsGridRow(target(start)), "run-1");
    const select = (n: number) => list.show(targetAsGridRow(target(n)));
    const command = runCommand(`review.priority.${digit}`);
    expect(calls.some((call) => call.url.includes("/review-counts"))).toBe(true);
    const moves = 1 + draw(6);
    for (let move = 0; move < moves; move += 1) select(start + 1 + draw(25));
    release(jsonResponse({ case_id: "sample", exists: bound }));
    expect(await command).toEqual({ ok: true });
    const writes = calls.filter((call) => call.url.endsWith("/review-batch"));
    list.off();
    expect(writes.map((call) => call.body)).toMatchObject([
      {
        targets: [target(start).ref],
        ...(bound ? { tag_ids: [id] } : { add_tags: [`우선순위 ${digit}`] }),
      },
    ]);
  }
});
