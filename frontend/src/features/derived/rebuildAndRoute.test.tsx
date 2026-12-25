// biome-ignore-all lint/a11y: tests drive the ARIA grid through its DOM roles
/** WHY: evidence set: 통합 보기 after a rebuild, in another case, and when its own route changes underneath it. */
import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { getCommand, getCommandContext, resetCommandRegistry } from "../../commands/registry";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { DerivedFeature } from "./DerivedFeature";
import { DerivedPane } from "./DerivedPane";
import { useDerivedStore } from "./store";

const RUN = "run-1";

function go(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

function row(normalized: string, count: number) {
  return {
    value: normalized.toUpperCase(),
    normalized,
    semantic: "account",
    semantics: { account: count },
    count,
    kinds: { eventlog: count },
    families: { "eventlog-event": count },
    first_seen: null,
    last_seen: null,
    sample_count: 1,
  };
}

const source = (id: string) => ({
  status: "ready",
  analysis_id: id,
  source: "analysis",
  generated_at: null,
  coverage: "complete",
});

/** WHY: evidence set: A server whose set `analysis_id` is `built()` and whose alice count follows it. */
function server(built: () => string, extra: Parameters<typeof installFetch>[0] = {}) {
  const rows = () => [row("alice", built() === "set-1" ? 3 : 9), row("bob", 2)];
  return installFetch({
    ...extra,
    "/derived/people/graph": () =>
      jsonResponse({
        run_id: RUN,
        table: "people",
        label: "사람 식별자",
        source: source(built()),
        center: "v:people:alice",
        nodes: [
          {
            id: "v:people:alice",
            type: "value",
            center: true,
            table: "people",
            table_label: "사람 식별자",
            normalized: "alice",
            label: "ALICE",
            count: built() === "set-1" ? 3 : 9,
            in_table: true,
          },
          {
            id: "v:people:bob",
            type: "value",
            center: false,
            table: "people",
            table_label: "사람 식별자",
            normalized: "bob",
            label: "BOB",
            count: 2,
            in_table: true,
            rows: 1,
          },
        ],
        edges: [],
        rows: 0,
        rows_read: 0,
        values: 1,
        dropped_values: 0,
        truncated: false,
        max_nodes: 200,
      }),
    "/derived/people/rows": () => jsonResponse({ samples: [] }),
    "/derived/people": (url) => {
      const q = url.searchParams.get("q") ?? "";
      const list = rows().filter((r) => r.normalized.includes(q));
      return jsonResponse({
        run_id: RUN,
        table: "people",
        label: "사람 식별자",
        source: source(built()),
        total: 2,
        matched: list.length,
        limit: 200,
        sort: "count",
        q: q || null,
        kind: null,
        rows: list,
        next_cursor: null,
      });
    },
    "/derived": () =>
      jsonResponse({
        run_id: RUN,
        source: source(built()),
        tables: [
          {
            table: "people",
            label: "사람 식별자",
            rows: 2,
            occurrences: 5,
            capped: false,
            cap_reason: null,
            dropped_values: 0,
            by_kind: { eventlog: 5 },
            by_semantic: {},
          },
        ],
      }),
  });
}

const derivedJob = (id: string, status: string) => ({
  analysis_id: id,
  kind: "derived",
  status,
  created_at: "2026-10-12T01:00:00Z",
  progress: { done: 0, total: null, unit: "", message: "", percent: null },
  row_count: 0,
  summary: {},
  error: null,
});

beforeEach(() => {
  resetCommandRegistry();
  useDerivedStore.setState({
    selected: null,
    loadMore: null,
    focusRows: null,
    rebuilding: {},
    active: null,
    graphMode: false,
  });
});
afterEach(() => {
  cleanup();
  resetCommandRegistry();
  vi.unstubAllGlobals();
});

it("a rebuild running in one case does not block the rebuild of another case", async () => {
  server(() => "set-1", {
    "/analyses": (url, init) =>
      init?.method === "POST"
        ? jsonResponse({ analysis_id: "job-a", status: "queued" }, 202)
        : jsonResponse({ analyses: url.pathname.includes("run-1") ? [derivedJob("job-a", "running")] : [] }),
  });
  go("#/case/run-1/explore/derived/people");
  const view = renderWithClient(<DerivedFeature runId="run-1" />);
  const rebuild = () => getCommand("derived.rebuild");
  await act(async () => {
    await rebuild()?.run(getCommandContext());
  });
  expect(rebuild()?.disabledReason?.(getCommandContext())).toBe("통합 보기를 만드는 중입니다");

  act(() => go("#/case/run-2/explore/derived/people"));
  view.rerender(<DerivedFeature runId="run-2" />);
  expect(rebuild()?.disabledReason?.(getCommandContext())).toBeUndefined();

  act(() => go("#/case/run-1/explore/derived/people"));
  view.rerender(<DerivedFeature runId="run-1" />);
  expect(rebuild()?.disabledReason?.(getCommandContext())).toBe("통합 보기를 만드는 중입니다");
});

it.each([
  ["원본 행", "건수 9"],
  ["연결 그래프", "건수 9"],
])("the chosen value shows the rebuilt set's count, not the old one (%s)", async (mode, expected) => {
  let built = "set-1";
  let status = "running";
  server(() => built, {
    "/analyses": (_url, init) =>
      init?.method === "POST"
        ? jsonResponse({ analysis_id: "job-a", status: "queued" }, 202)
        : jsonResponse({ analyses: [derivedJob("job-a", status)] }),
  });
  go("#/case/run-1/explore/derived/people");
  const { client } = renderWithClient(
    <>
      <DerivedFeature runId="run-1" />
      <DerivedPane />
    </>,
  );
  const grid = await screen.findByRole("grid", { name: "사람 식별자 표" });
  fireEvent.click(await within(grid).findByText("ALICE"));
  fireEvent.click(screen.getByRole("button", { name: mode }));
  const panel = screen.getByTestId("derived-rows");
  const shown = () =>
    `${panel.textContent} ${[...panel.querySelectorAll("[aria-label]")].map((el) => el.getAttribute("aria-label")).join(" ")}`;
  await waitFor(() => expect(shown()).toContain("건수 3"));

  await act(async () => {
    await getCommand("derived.rebuild")?.run(getCommandContext());
  });
  await waitFor(() => expect(client.getQueryData(["analyses", "run-1"])).toBeTruthy());
  built = "set-2";
  status = "completed";
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["analyses", "run-1"] });
  });
  await waitFor(() =>
    expect(within(grid).getByText("ALICE").closest('[role="row"]')?.textContent).toContain("9"),
  );
  await waitFor(() => expect(shown()).toContain(expected));
  expect(shown()).not.toContain("건수 3");
  expect(useDerivedStore.getState().selected?.row.count).toBe(9);
});

it("a graph value of the same table opens that table searched for the value", async () => {
  server(() => "set-1");
  go("#/case/run-1/explore/derived/people?q=ali");
  renderWithClient(<DerivedPane />);
  const grid = await screen.findByRole("grid", { name: "사람 식별자 표" });
  fireEvent.click(await within(grid).findByText("ALICE"));
  fireEvent.click(screen.getByRole("button", { name: "연결 그래프" }));
  fireEvent.click(await screen.findByRole("button", { name: /값: BOB/ }));
  await waitFor(() => expect(within(grid).queryByText("BOB")).toBeTruthy());
  const box = screen.getByRole("searchbox", { name: "값 검색" }) as HTMLInputElement;
  expect(box.value).toBe("bob");
  await new Promise((resolve) => setTimeout(resolve, 350));
  expect(useAppStore.getState().route.q).toBe("bob");
});

it("a pause after a space keeps the space in the search box", async () => {
  server(() => "set-1");
  go("#/case/run-1/explore/derived/people");
  renderWithClient(<DerivedPane />);
  const box = (await screen.findByRole("searchbox", { name: "값 검색" })) as HTMLInputElement;
  fireEvent.change(box, { target: { value: "Program " } });
  await waitFor(() => expect(useAppStore.getState().route.q).toBe("Program"));
  await new Promise((resolve) => setTimeout(resolve, 300));
  expect(box.value).toBe("Program ");
});
