import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CollectionId } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { InstalledProgramsPane } from "../installed-programs/InstalledProgramsPane";
import { UserActivityPane } from "./UserActivityPane";

const RUN = "run-1";
const TOTAL = 603;

const page = (make: (index: number) => object) => (url: URL) => {
  const offset = Number(url.searchParams.get("offset") ?? 0);
  const limit = Number(url.searchParams.get("limit") ?? 250);
  const size = Math.max(0, Math.min(limit, TOTAL - offset));
  return jsonResponse({
    run_id: RUN,
    total: TOTAL,
    rows: Array.from({ length: size }, (_, i) => make(offset + i)),
  });
};

const PANES: {
  name: string;
  collection: CollectionId;
  pane: ReactElement;
  routes: Parameters<typeof installFetch>[0];
}[] = [
  {
    name: "사용자 행위",
    collection: "user-activity" as const,
    pane: <UserActivityPane />,
    routes: {
      "/user-activity/rows": page((i) => ({
        time: "2026-10-01T09:00:00Z",
        user: "analyst",
        action: "logon",
        target: `target-${i}`,
        direct: true,
        basis: "x",
      })),
      "/user-activity": () => jsonResponse({ run_id: RUN, categories: [] }),
    },
  },
  {
    name: "설치 프로그램",
    collection: "installed-programs" as const,
    pane: <InstalledProgramsPane />,
    routes: {
      "/installed-programs/rows": page((i) => ({
        name: `program-${i}`,
        publisher: "x",
        category: "기타",
        status: "설치됨",
        install_time: "",
        uninstall_time: "",
        last_run: "",
        run_count: 0,
        risk_tags: [],
        linked_trace_count: 0,
        match_basis: "exact-path",
        is_system_component: false,
      })),
      "/installed-programs": () =>
        jsonResponse({ run_id: RUN, total: TOTAL, hidden_system_component_count: 0 }),
    },
  },
];

beforeEach(() => vi.unstubAllGlobals());
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe.each(PANES)("$name beyond the first server page", ({ name, collection, pane, routes }) => {
  it("says how many of the rows are shown and loads the rest without gaps or repeats", async () => {
    useAppStore.getState().navigate({ runId: RUN, collection });
    const calls = installFetch(routes);
    renderWithClient(pane);
    expect(await screen.findByText("전체 603건 중 250건 표시")).toBeTruthy();
    const table = screen.getByRole("table", { name: `${name} 표` });
    expect(table.getAttribute("aria-rowcount")).toBe(String(TOTAL + 1));
    fireEvent.click(screen.getByRole("button", { name: "더 불러오기" }));
    await screen.findByText("전체 603건 중 500건 표시");
    fireEvent.click(screen.getByRole("button", { name: "더 불러오기" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "더 불러오기" })).toBeNull());
    expect(screen.getByText("전체 603건")).toBeTruthy();
    expect(
      calls
        .filter((c) => c.url.includes("/rows"))
        .map((c) => new URL(c.url, "http://x").searchParams.get("offset")),
    ).toEqual(["0", "250", "500"]);
  });

  it("names an output that could not be read instead of calling the table empty", async () => {
    useAppStore.getState().navigate({ runId: RUN, collection });
    const rowsRoute = Object.keys(routes).find((route) => route.endsWith("/rows")) as string;
    const answer = (unreadable: object[]) => () =>
      jsonResponse({ run_id: RUN, total: 0, rows: [], unreadable_outputs: unreadable });
    installFetch({
      ...routes,
      [rowsRoute]: answer([{ kind: "windows-registry", reason: "결과 파일이 없습니다: r.json" }]),
    });
    renderWithClient(pane);
    const note = await screen.findByRole("note");
    expect(note.textContent).toContain("결과 파일 1개를 읽지 못해");
    expect(note.textContent).toContain("결과 파일이 없습니다: r.json");
    expect(screen.queryByText(/행이 없습니다/)).toBeNull();
    cleanup();
    installFetch({ ...routes, [rowsRoute]: answer([]) });
    renderWithClient(pane);
    await screen.findByText(/행이 없습니다/);
    expect(screen.queryByRole("note")).toBeNull();
  });
});
