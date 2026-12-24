import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunWithProgress } from "../../api/runsProgress";
import { registerAppSlots } from "../../app/registerSlots";
import { resetCommandRegistry } from "../../commands/registry";
import { parseHash } from "../../router";
import { Slot } from "../../shell/slots";
import { useAppStore } from "../../state/store";
import { useAnalysisStore } from "../analysis/store";
import { useCaseLinks } from "../case/caseLink";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { ProcessPage, ProcessPanel } from "./ProcessStage";
import { ReportPage, ReviewPanel } from "./ReviewReportStage";

configure({ asyncUtilTimeout: 5000 });
vi.mock("../grid/DataGrid", () => ({ DataGrid: () => <div data-testid="grid-stub" /> }));

const RUN = "run-1";

function show(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

function setRoute(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

const setRun = (over: Record<string, unknown> = {}) =>
  useAppStore.setState({
    runs: [
      { run_id: RUN, status: "completed", request: { root: "/ev/case1", mode: "fraud" }, ...over },
    ] as unknown as RunWithProgress[],
    runsStatus: "ok" as never,
  });

const definition = (term: string) =>
  screen.getAllByText(term).find((node) => node.tagName === "DT")?.nextElementSibling?.textContent;

beforeEach(() => {
  resetCommandRegistry();
  setRun();
  setRoute(`#/case/${RUN}/process`);
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
  useCaseLinks.setState({ byRun: {}, loading: {} });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("처리 화면", () => {
  it("a failed summary is not '기록된 처리 단계가 없습니다'", async () => {
    installFetch({ "/summary": () => jsonResponse({ detail: "요약 읽기 오류" }, 500) });
    show(<ProcessPage />);
    await screen.findByText(/요약 읽기 오류/);
    expect(screen.queryByText("기록된 처리 단계가 없습니다.")).toBeNull();
  });

  it("a run that has no summary yet keeps the plain empty line", async () => {
    installFetch({ "/summary": () => jsonResponse({ detail: "완료된 처리 작업이 아닙니다" }, 409) });
    show(<ProcessPage />);
    await screen.findByText("기록된 처리 단계가 없습니다.");
  });

  it("still discloses that the 공개 사항 could not be read when a plan is shown", async () => {
    installFetch({
      "/summary": () => jsonResponse({ detail: "요약 읽기 오류" }, 500),
      "/plan": () =>
        jsonResponse({ run_id: RUN, run_status: "completed", counts: {}, groups: [], elapsed_ms: 1 }),
    });
    show(<ProcessPage />);
    await screen.findByTestId("run-plan-summary");
    await screen.findByText(/요약 읽기 오류/);
  });

  it("does not claim 0 errors for a finished run, whose list row carries no progress", () => {
    installFetch({});
    show(<ProcessPage />);
    expect(definition("오류")).toBe("—");
    cleanup();
    setRun({ status: "running", progress: { error_count: 0 } });
    show(<ProcessPage />);
    expect(definition("오류")).toBe("0");
  });

  it("measures a finished run to its end, not to a later retry of it", () => {
    installFetch({});
    setRun({
      status: "failed",
      created_at: "2026-10-11T00:00:00Z",
      completed_at: "2026-10-11T00:05:00Z",
      updated_at: "2026-10-12T00:00:00Z",
    });
    show(<ProcessPage />);
    expect(definition("소요")).toBe("05:00");
  });

  it("a failed analyses query is not '미실행'", async () => {
    installFetch({ "/analyses": () => jsonResponse({ detail: "작업 목록 오류" }, 500) });
    const { container } = show(
      <>
        <ProcessPanel />
        <ProcessPage />
      </>,
    );
    await screen.findAllByText(/작업 목록 오류/);
    expect(container.textContent).not.toContain("미실행");
    expect(container.textContent).not.toContain("아직 실행하지 않았습니다");
    expect(container.textContent).not.toContain("결과 없음");
  });
});

describe("보고 전 점검 · 증거 해시", () => {
  it("does not say the run has no case while the link is unknown or could not be read", async () => {
    setRoute(`#/case/${RUN}/report/outputs`);
    installFetch({ "/processing-snapshot": () => jsonResponse({ detail: "연결 읽기 오류" }, 500) });
    show(<ReportPage />);
    const list = screen.getByRole("list", { name: "증거 해시 점검" });
    expect(list.textContent).not.toContain("케이스에 연결되지 않은 처리 작업");
    await waitFor(() => expect(list.textContent).toContain("읽지 못했습니다"));
    expect(list.textContent).not.toContain("케이스에 연결되지 않은 처리 작업");
  });

  it("says so for a run that really has none", async () => {
    setRoute(`#/case/${RUN}/report/outputs`);
    installFetch({
      "/processing-snapshot": () => jsonResponse({ source: "run-request", run_id: RUN, snapshot: {} }),
    });
    show(<ReportPage />);
    await screen.findByText(/케이스에 연결되지 않은 처리 작업/);
  });
});

it("a tree that could not be read is not a run without 특이사항", async () => {
  setRoute(`#/case/${RUN}/review/board`);
  installFetch({ "/tree": () => jsonResponse({ detail: "트리 읽기 오류" }, 500) });
  show(<ReviewPanel />);
  const note = await screen.findByText(/특이사항 요약을 불러오지 못했습니다/);
  expect(note.textContent).toContain("트리 읽기 오류");
  expect(screen.queryByTestId("review-flags-none")).toBeNull();
});

it("a report message of one run does not stay on the next run's page", async () => {
  registerAppSlots();
  setRoute(`#/case/${RUN}/report/outputs`);
  installFetch({
    "/report-include-relevant": () => jsonResponse({ detail: "합성 쓰기 오류" }, 500),
    "/report-summary": (url) =>
      jsonResponse({
        run_id: url.pathname.split("/")[3],
        case_id: "c",
        exists: true,
        included: 0,
        included_bookmarks: 0,
        relevant_left_out: 1,
        unnamed: 0,
        unnamed_included: 0,
        reviewers: [],
        max_items: 5000,
        preview: { marks: [], bookmarks: [] },
      }),
  });
  show(<Slot name="grid" />);
  fireEvent.click(await screen.findByTestId("report-include-relevant"));
  fireEvent.click(screen.getByTestId("report-include-relevant-confirm"));
  await screen.findByText(/보고서에 포함하지 못했습니다/);
  act(() => setRoute("#/case/run-2/report/outputs"));
  await waitFor(() => expect(screen.queryByText(/보고서에 포함하지 못했습니다/)).toBeNull());
});
