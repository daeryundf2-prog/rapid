// biome-ignore-all lint/a11y: tests drive the panes through their DOM roles
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AnalysisState } from "../../api/analyses";
import type { RunWithProgress } from "../../api/runsProgress";
import { resetCommandRegistry } from "../../commands/registry";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { AnalysisDialog } from "./AnalysisDialog";
import { AnalysisFeature } from "./AnalysisFeature";
import { AnalysisPane } from "./AnalysisPane";
import { AnalysisProgressChip } from "./AnalysisProgressChip";
import { defaultForm, validateAnalysisForm } from "./analysisForm";
import { formatDuration } from "./kinds";
import { useAnalysisStore } from "./store";

configure({ asyncUtilTimeout: 5000 });
vi.mock("../grid/DataGrid", () => ({ DataGrid: () => <div data-testid="grid-stub" /> }));

const RUN = "run-1";

function job(over: Partial<AnalysisState> & Pick<AnalysisState, "kind" | "status">): AnalysisState {
  return {
    analysis_id: "j1",
    options: {},
    created_at: "2026-10-12T01:00:00Z",
    progress: { done: 0, total: null, unit: "", message: "", percent: null },
    row_count: 1,
    ...over,
  };
}

function setRoute(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

const newClient = () => new QueryClient({ defaultOptions: { queries: { retry: false } } });
const show = (ui: ReactElement, client = newClient()) =>
  render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);

beforeEach(() => {
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
  useAppStore.setState({
    runs: [{ run_id: RUN, status: "completed", request: { root: "/ev/a" } }] as unknown as RunWithProgress[],
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetCommandRegistry();
});

const discover = () =>
  jsonResponse({ analyses: [job({ analysis_id: "d1", kind: "vsc-discover", status: "completed" })] });

describe("snapshot choices", () => {
  it("are read without the sort index, which answers no rows while it builds", async () => {
    installFetch({
      "/rows": (url) =>
        url.searchParams.has("sort")
          ? jsonResponse({
              rows: [],
              record_count: 1,
              sort: { key: "details.score", order: "desc", status: "building", progress: 0 },
            })
          : jsonResponse({
              rows: [{ details: { snapshot_root: "/snap1", score: 9 }, record_index: 0 }],
              record_count: 1,
            }),
      "/analyses": discover,
    });
    show(<AnalysisDialog kind="vsc-compare" runId={RUN} onClose={() => {}} />);
    await screen.findByTestId("snapshot-loading");
    await waitFor(() => expect(screen.queryByTestId("snapshot-loading")).toBeNull());
    expect(screen.getByRole("option", { name: /\/snap1/ })).toBeTruthy();
  });

  it("say so when they cannot be read", async () => {
    installFetch({
      "/rows": () => jsonResponse({ detail: "행 읽기 오류" }, 500),
      "/analyses": discover,
    });
    show(<AnalysisDialog kind="vsc-compare" runId={RUN} onClose={() => {}} />);
    expect(await screen.findByText(/스냅샷 목록을 불러오지 못했습니다: 행 읽기 오류/)).toBeTruthy();
  });
});

describe("internal jobs in the status chip", () => {
  it("does not offer a results page a search-index job does not have", async () => {
    setRoute(`#/case/${RUN}/explore/files`);
    installFetch({
      "/analyses": () => jsonResponse({ analyses: [job({ kind: "search-index", status: "running" })] }),
    });
    show(<AnalysisProgressChip />);
    const chip = await screen.findByTestId("analysis-progress-chip");
    expect(chip.textContent).toContain("검색 색인");
    expect(screen.queryByTestId("analysis-chip-open")).toBeNull();
  });

  it("still opens a job that has one", async () => {
    setRoute(`#/case/${RUN}/explore/files`);
    installFetch({
      "/analyses": () => jsonResponse({ analyses: [job({ kind: "carve", status: "running" })] }),
    });
    show(<AnalysisProgressChip />);
    fireEvent.click(await screen.findByTestId("analysis-chip-open"));
    expect(window.location.hash).toBe(`#/case/${RUN}/explore/analysis/carve?id=j1`);
  });
});

describe("a failed analyses query is not '미실행'", () => {
  it.each([`#/case/${RUN}/explore/analysis`, `#/case/${RUN}/explore/analysis/carve`])("%s", async (hash) => {
    setRoute(hash);
    installFetch({ "/analyses": () => jsonResponse({ detail: "작업 목록 오류" }, 500) });
    const { container } = show(<AnalysisPane />);
    await waitFor(() => expect(container.textContent).toContain("작업 목록 오류"));
    expect(container.textContent).not.toContain("미실행");
    expect(container.textContent).not.toContain("아직 실행하지 않았습니다");
  });
});

it("closes the run dialog when another case opens: its preset belongs to the first case", async () => {
  installFetch({ "/analyses": discover, "/rows": () => jsonResponse({ rows: [] }) });
  const client = newClient();
  const ui = (runId: string) => (
    <QueryClientProvider client={client}>
      <AnalysisFeature runId={runId} />
    </QueryClientProvider>
  );
  const view = render(ui(RUN));
  useAnalysisStore.getState().openDialog({ kind: "ocr-batch", preset: { locators: ["/media/1"] } });
  await screen.findByRole("dialog");
  view.rerender(ui("run-2"));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(useAnalysisStore.getState().dialog).toBeNull();
});

it("rejects a source extension it would not send", () => {
  const form = { ...defaultForm("carve"), ext: ".bin, tar.gz" };
  expect(validateAnalysisForm("carve", form).ext).toContain("tar.gz");
  expect(validateAnalysisForm("carve", { ...form, ext: "*.Log; .TXT .log" }).ext).toBeUndefined();
});

it("formats durations without 60초", () => {
  expect(formatDuration(59.7)).toBe("1분 0초");
  expect(formatDuration(119.6)).toBe("2분 0초");
  expect(formatDuration(3599.7)).toBe("1시간 0분");
  expect(formatDuration(9.97)).toBe("10초");
});
