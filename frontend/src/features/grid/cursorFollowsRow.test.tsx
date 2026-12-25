import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { connectGridToShell } from "../../app/gridBridge";
import { reviewScope } from "../../commands/verdict";
import { ContextHint } from "../../shell/ContextHint";
import { resetAppStore } from "../../state/store";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import {
  fileCandidates,
  installFetch,
  jsonResponse,
  mockLayout,
  renderWithClient,
  resetGridStore,
} from "./testSupport";

let restoreLayout = () => {};
let disconnect = () => {};
let served = [0, 1, 2, 3];

const file = (id: number) => ({ ...fileCandidates(id, id + 1)[0], candidate_index: id, modified_at: null });
const rows = () => screen.queryAllByRole("row").filter((el) => el.hasAttribute("data-index"));
const rowOf = (id: number) => rows().find((el) => el.textContent?.includes(`file-${id}.txt`)) as HTMLElement;
const hint = () => screen.getByTestId("status-hint-scope").textContent;

beforeEach(() => {
  served = [0, 1, 2, 3];
  resetAppStore({ route: { runId: "run-1", collection: "files" } });
  resetGridStore();
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, runId: "run-1", collection: { id: "files" }, q: "", rowRef: null },
  }));
  restoreLayout = mockLayout();
  disconnect = connectGridToShell();
  installFetch({
    "/files": () =>
      jsonResponse({ candidates: served.map(file), total: served.length, offset: 0, limit: 200 }),
  });
});
afterEach(() => {
  cleanup();
  disconnect();
  restoreLayout();
  vi.unstubAllGlobals();
});

async function openList() {
  const { client } = renderWithClient(
    <>
      <DataGrid />
      <ContextHint />
    </>,
  );
  await waitFor(() => expect(rows()).toHaveLength(4));
  const refresh = async (next: number[]) => {
    served = next;
    await act(() => client.invalidateQueries());
    await waitFor(() => expect(rows()).toHaveLength(next.length));
  };
  return refresh;
}

it("a refresh that shifts the rows keeps the cursor and the verdict on the same file", async () => {
  const refresh = await openList();
  fireEvent.mouseDown(rowOf(2), { button: 0 });
  await refresh([7, 8, 0, 1, 2, 3]);
  expect(rowOf(2).tabIndex).toBe(0);
  expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-2.txt"]);
  expect(hint()).toContain("file-2.txt");
});

it("a refresh without the cursor's file chooses no other file", async () => {
  const refresh = await openList();
  fireEvent.mouseDown(rowOf(2), { button: 0 });
  await refresh([0, 1, 3]);
  await waitFor(() => expect(hint()).toBe("판정 대상 판정할 행을 고르세요"));
  expect(reviewScope().rows).toEqual([]);
  fireEvent.mouseDown(rowOf(3), { button: 0 });
  expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-3.txt"]);
});

it("the first row the list shows by itself is kept through a refresh too", async () => {
  const refresh = await openList();
  await waitFor(() => expect(hint()).toContain("file-0.txt"));
  await refresh([9, 0, 1, 2]);
  expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-0.txt"]);
});

it("ticked files a refresh took away are counted as hidden, and the rest are judged", async () => {
  const refresh = await openList();
  for (const id of [1, 3]) fireEvent.click(within(rowOf(id)).getByRole("checkbox"));
  await refresh([0, 3]);
  await waitFor(() => expect(hint()).toContain("숨은 선택 1건 제외"));
  expect(reviewScope().rows.map((row) => row.title)).toEqual(["file-3.txt"]);
});
