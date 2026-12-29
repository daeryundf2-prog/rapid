// biome-ignore-all lint/a11y: tests drive the rail / panels through their DOM roles
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAnnouncer } from "../../a11y/announcer";
import { LiveRegion } from "../../a11y/primitives";
import type { AnalysisState } from "../../api/analyses";
import type { RunWithProgress } from "../../api/runsProgress";
import { resetCommandRegistry, runCommand } from "../../commands/registry";
import {
  canonicalizeHash,
  EMPTY_ROUTE,
  isLegacyCaseHash,
  parseHash,
  serializeRoute,
  stageOf,
} from "../../router";
import { dispatchShortcut } from "../../shortcuts";
import { useAppStore } from "../../state/store";
import { registerAnalysisCommands } from "../analysis/commands";
import { useAnalysisStore } from "../analysis/store";
import { useCaseLinks } from "../case/caseLink";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { elapsedOf, ProcessPanel } from "./ProcessPanel";
import { ProcessPage } from "./ProcessStage";
import { ReviewPanel } from "./ReviewPanel";
import { ReportPage } from "./ReviewReportStage";
import { StageRail } from "./StageRail";
import { registerStageCommands, resetStageMemory } from "./stages";

configure({ asyncUtilTimeout: 5000 });

vi.mock("../grid/DataGrid", () => ({ DataGrid: () => <div data-testid="grid-stub" /> }));

const RUN = "run-1";

function setRoute(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

function renderWithClient(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

/** WHY: `GET /api/runs/{id}/processing-snapshot` of RUN linked to case `linked-case`, evidence `e1`. */
function linkedSnapshot(body: Record<string, unknown> = {}) {
  return {
    source: "case-db",
    run_id: RUN,
    case_id: "linked-case",
    evidence_citation_id: "e1",
    captured_at: null,
    snapshot: body,
    case: { case_number: "A-1", examiner: "검사" },
    evidence: { evidence_number: "E-01" },
  };
}

const FORCED_LINK = { run_root: "D:/copy/disk.E01", evidence_path: "E:/orig/disk.E01", reason: "사본" };

function job(
  over: Partial<AnalysisState> & Pick<AnalysisState, "analysis_id" | "kind" | "status">,
): AnalysisState {
  return {
    options: {},
    created_at: "2026-10-12T01:00:00Z",
    progress: { done: 1, total: 4, unit: "파일", message: "", percent: 25 },
    row_count: 0,
    ...over,
  };
}

let off: Array<() => void> = [];

beforeEach(() => {
  resetCommandRegistry();
  resetStageMemory();
  useAppStore.setState({
    route: { ...EMPTY_ROUTE },
    runs: [
      { run_id: RUN, status: "completed", request: { root: "C:/ev/case1", mode: "fraud" } },
      { run_id: "run-2", status: "running", request: { root: "C:/ev/case2" }, progress: { error_count: 2 } },
    ] as unknown as RunWithProgress[],
  });
  useAnalysisStore.setState({ runId: null, analyses: [], dialog: null });
  window.location.hash = "";
});
afterEach(() => {
  cleanup();
  resetAnnouncer();
  useCaseLinks.setState({ byRun: {} });
  for (const fn of off) fn();
  off = [];
  vi.unstubAllGlobals();
  resetCommandRegistry();
});

describe("stage URLs and legacy redirects (console-ia §3, Q-IA-2)", () => {
  it("serialises every collection under its stage", () => {
    const at = (collection: never, extra = {}) => serializeRoute({ runId: "r", collection, ...extra });
    expect(at("intake" as never)).toBe("#/case/r/intake");
    expect(at("process" as never, { kind: "carve" })).toBe("#/case/r/process/carve");
    expect(at("artifacts" as never, { kind: "eventlog" })).toBe("#/case/r/explore/artifacts/eventlog");
    expect(at("analysis" as never, { kind: "carve", analysisId: "a1" })).toBe(
      "#/case/r/explore/analysis/carve?id=a1",
    );
    expect(at("review" as never, { status: "relevant" })).toBe("#/case/r/review/board/relevant");
    expect(at("outputs" as never)).toBe("#/case/r/report/outputs");
    expect(stageOf({ collection: "timeline" })).toBe("explore");
    expect(stageOf({ collection: "outputs" })).toBe("report");
  });

  it("parses the stage form; a bare explore / review / report opens the stage home", () => {
    expect(parseHash("#/case/r/explore")).toMatchObject({ collection: "files" });
    expect(parseHash("#/case/r/review")).toMatchObject({ collection: "review" });
    expect(parseHash("#/case/r/report")).toMatchObject({ collection: "outputs" });
    expect(parseHash("#/case/r/process")).toEqual({ runId: "r", collection: "process" });
  });

  it("rewrites an old link to the stage form in place (history replace), keeping row and filters", () => {
    const old = "#/case/x/artifacts/eventlog?row=artifacts%7Ceventlog%7C%2Fartifacts%2F3%7C%7C&types=a&q=k";
    window.location.hash = old;
    expect(isLegacyCaseHash(old)).toBe(true);
    const before = window.history.length;
    const route = canonicalizeHash();
    expect(route).toMatchObject({ collection: "artifacts", kind: "eventlog", types: ["a"], q: "k" });
    expect(window.location.hash).toBe(
      "#/case/x/explore/artifacts/eventlog?q=k&row=artifacts%7Ceventlog%7C%2Fartifacts%2F3%7C%7C&types=a",
    );
    expect(parseHash(window.location.hash).row).toEqual({
      collection: "artifacts",
      kind: "eventlog",
      locator: "/artifacts/3",
    });
    expect(window.history.length).toBe(before);
    expect(isLegacyCaseHash(window.location.hash)).toBe(false);
    for (const [legacy, stage] of [
      ["#/case/x/review/needs-review", "#/case/x/review/board/needs-review"],
      ["#/case/x/outputs", "#/case/x/report/outputs"],
      ["#/case/x/files", "#/case/x/explore/files"],
      ["#/case/x/intake", "#/case/x/intake"],
    ]) {
      expect(serializeRoute(parseHash(legacy as string))).toBe(stage);
    }
  });

  it("never rewrites a fragment that still carries the launch token", () => {
    window.location.hash = "#/case/x/files?token=abc";
    expect(canonicalizeHash()).toBeNull();
    expect(window.location.hash).toBe("#/case/x/files?token=abc");
  });
});

describe("stage rail (Q-IA-1)", () => {
  it("Alt+1..5 switch stages, the rail marks the current one, and each stage returns to its last view", () => {
    off.push(registerStageCommands());
    setRoute(`#/case/${RUN}/explore/artifacts/eventlog?q=x`);
    render(<StageRail />);
    const rail = screen.getByRole("navigation", { name: "작업 단계" });
    const button = (name: string) => within(rail).getByRole("button", { name });
    expect(button("탐색").getAttribute("aria-current")).toBe("page");
    expect(button("처리").getAttribute("aria-keyshortcuts")).toBe("Alt+2");

    const press = (digit: string) => {
      let claimed = false;
      act(() => {
        claimed = dispatchShortcut(
          new KeyboardEvent("keydown", {
            key: digit,
            code: `Digit${digit}`,
            altKey: true,
            cancelable: true,
          }),
        );
      });
      return claimed;
    };
    expect(press("2")).toBe(true);
    expect(window.location.hash).toBe(`#/case/${RUN}/process`);
    expect(button("처리").getAttribute("aria-current")).toBe("page");
    press("4");
    expect(window.location.hash).toBe(`#/case/${RUN}/review/board`);
    press("5");
    expect(window.location.hash).toBe(`#/case/${RUN}/report/outputs`);
    press("1");
    expect(window.location.hash).toBe(`#/case/${RUN}/intake`);
    // Back to 탐색: the remembered view, not the stage home.
    press("3");
    expect(window.location.hash).toBe(`#/case/${RUN}/explore/artifacts/eventlog?q=x`);
    fireEvent.click(button("검토"));
    expect(window.location.hash).toBe(`#/case/${RUN}/review/board`);
  });

  it("without a case the rail is not drawn; the stage commands still say why (F24)", async () => {
    off.push(registerStageCommands());
    render(<StageRail />);
    expect(screen.queryByTestId("stage-rail")).toBeNull();
    expect(screen.queryByRole("button", { name: "처리" })).toBeNull();
    expect(await runCommand("stage.process")).toEqual({ ok: false, reason: "케이스를 먼저 선택하세요" });
  });
});

describe("처리 stage (Q-IA-3)", () => {
  it("hunt4 #4: a retried run keeps its own 소요 (completed_at, not the retry's updated_at)", () => {
    const failed = {
      status: "failed",
      created_at: "2026-12-25T10:00:00Z",
      completed_at: "2026-12-25T10:05:00Z",
      // WHY: RunJobStore.retry() touches the updated_at timestamp hours later.
      updated_at: "2026-12-25T14:00:00Z",
    };
    expect(elapsedOf(failed, Date.parse("2026-12-25T15:00:00Z"))).toBe("05:00");
  });

  it("lists runs in the panel; an analysis row shows progress, stops its job and links its result to 탐색", async () => {
    setRoute(`#/case/${RUN}/process/carve`);
    installFetch({
      "/summary": () => jsonResponse({ steps: [{ step: "files", status: "completed", record_count: 30 }] }),
      "/analyses": () =>
        jsonResponse({
          analyses: [
            job({ analysis_id: "c2", kind: "carve", status: "running" }),
            job({ analysis_id: "c1", kind: "carve", status: "completed", row_count: 7 }),
          ],
        }),
    });
    off.push(registerAnalysisCommands(new QueryClient()));
    renderWithClient(
      <>
        <ProcessPanel />
        <ProcessPage />
      </>,
    );
    const panel = screen.getByTestId("process-panel");
    const runs = within(panel).getByRole("list", { name: "처리 작업" });
    expect(within(runs).getAllByRole("link")).toHaveLength(2);
    expect(within(runs).getByRole("link", { current: "page" }).textContent).toContain("case1");
    expect(within(runs).getAllByRole("link")[1]?.textContent).toContain("오류 2");

    const card = await screen.findByTestId("analysis-card-carve");
    await waitFor(() => expect(card.className).toContain("is-selected"));
    await waitFor(() => expect(within(card).getByTestId("analysis-results-link")).toBeTruthy());
    const results = within(card).getByTestId("analysis-results-link");
    expect(results.getAttribute("href")).toBe(`#/case/${RUN}/explore/analysis/carve?id=c1`);
    expect(results.textContent).toContain("7건");
    expect(within(card).queryByRole("button", { name: "카빙 실행…" })).toBeNull();
    expect(within(card).getByRole("button", { name: "분석 취소" }).getAttribute("aria-disabled")).toBeNull();
    expect(within(card).getByRole("progressbar", { name: "카빙 진행률" })).toBeTruthy();
    expect(within(card).getByRole("table", { name: "실행 이력" })).toBeTruthy();
    // Picking a history row marks it (aria-pressed) and 결과 보기 follows it.
    const pick = within(card)
      .getAllByRole("button")
      .find((b) => b.dataset.analysisId === "c2") as HTMLElement;
    fireEvent.click(pick);
    expect(pick.getAttribute("aria-pressed")).toBe("true");
    expect(within(card).getByTestId("analysis-results-link").getAttribute("href")).toBe(
      `#/case/${RUN}/explore/analysis/carve?id=c2`,
    );
    // Step ids read in Korean (files → 파일 목록).
    expect(screen.getByTestId("process-quiet-steps").textContent).toContain("파일 목록");
    expect(screen.getAllByTestId(/^analysis-card-/)).toHaveLength(7);
  });

  it("reads 처리 문제 again when a later run in the folder starts or stops", async () => {
    setRoute(`#/case/${RUN}/process`);
    let asked = 0;
    installFetch({
      [`/runs/${RUN}/problems`]: () => {
        asked += 1;
        return jsonResponse({ groups: [] });
      },
    });
    renderWithClient(<ProcessPage />);
    await waitFor(() => expect(asked).toBe(1));
    const outcome = (plan_outcome: string) =>
      act(() => {
        const s = useAppStore.getState();
        s.setRuns(
          s.runs.map((run) => (run.run_id === RUN ? { ...run, status: "completed", plan_outcome } : run)),
        );
      });
    outcome("rerun-running");
    await waitFor(() => expect(asked).toBe(2));
    outcome("rerun-stopped");
    await waitFor(() => expect(asked).toBe(3));
  });

  it("the analysis table has each state and its run button; the plan table reads counts and notes (S8)", async () => {
    setRoute(`#/case/${RUN}/process`);
    installFetch({
      "/summary": () =>
        jsonResponse({
          steps: [
            { name: "files", status: "completed", candidate_count: 4770, scanned_file_count: 19033 },
            {
              name: "docs-extract",
              status: "skipped",
              disabled: true,
              disabled_reason: "extraction-disabled-by-default; rerun with --extract",
            },
            {
              name: "artifacts-browser",
              status: "completed",
              artifact_count: 0,
              warning_level: "notice",
              warning_messages: ["No browser artifact rows were collected."],
            },
          ],
        }),
      "/analyses": () =>
        jsonResponse({
          analyses: [
            job({
              analysis_id: "c1",
              kind: "carve",
              status: "completed",
              row_count: 35,
              finished_at: "2026-10-12T12:37:17Z",
            }),
          ],
        }),
    });
    off.push(registerAnalysisCommands(new QueryClient()));
    renderWithClient(<ProcessPage />);
    const state = within(screen.getByTestId("analysis-card-carve")).getByTestId("analysis-last");
    await waitFor(() => expect(state.textContent).toMatch(/^완료결과 35건 보기/));
    const idle = within(screen.getByTestId("analysis-card-ocr-batch")).getByTestId("analysis-last");
    expect(idle.textContent).toBe("미실행");
    fireEvent.click(
      within(screen.getByTestId("analysis-card-carve")).getByRole("button", { name: "카빙 실행…" }),
    );
    await waitFor(() => expect(useAnalysisStore.getState().dialog?.kind).toBe("carve"));

    const table = await screen.findByTestId("process-quiet-steps");
    expect(table.textContent).toContain("후보 4,770");
    expect(table.textContent).toContain("스캔 19,033");
    expect(table.textContent).toContain("기본 설정에서 꺼짐");
    expect(table.textContent).toContain("메시지 1건");
    expect(table.textContent).not.toMatch(/disabled-by-default|No browser/);
    expect(screen.getByText("3단계 · 완료 2 · 건너뜀 1")).toBeTruthy();
    // No "P2" placeholder sentence any more: the table is the plan.
    expect(screen.queryByText(/P2/)).toBeNull();
  });
});

describe("검토 / 보고 stages (Q-IA-5)", () => {
  it("the review panel lists statuses with counts, bookmarks and tags as board filters", async () => {
    setRoute(`#/case/${RUN}/review/board/relevant`);
    installFetch({
      "/review-counts": () =>
        jsonResponse({
          run_id: RUN,
          database: "d",
          case_id: "c",
          exists: true,
          by_status: { relevant: 2, excluded: 1 },
          include_in_report: 1,
          case_json: { bookmarks: 4, include_in_report: 0 },
          report_candidates: 1,
        }),
      "/case": () => jsonResponse({ exists: false, case: null }),
      "/review-map": () =>
        jsonResponse({
          marks: [
            {
              collection: "files",
              kind: "",
              locator: "/candidates/1",
              status: "relevant",
              tags: ["악성"],
              note: "n",
            },
            {
              collection: "files",
              kind: "",
              locator: "/candidates/2",
              status: "",
              tags: ["북마크"],
              note: "",
            },
            {
              collection: "files",
              kind: "",
              locator: "/candidates/3",
              status: "",
              tags: ["북마크"],
              note: "",
            },
          ],
        }),
    });
    renderWithClient(<ReviewPanel />);
    const statuses = await screen.findByRole("list", { name: "판정" });
    await waitFor(() =>
      expect(within(statuses).getByRole("link", { name: /^관련 있음 ?\d+$/ }).textContent).toContain("2"),
    );
    expect(within(statuses).getByRole("link", { current: "page" }).textContent).toContain("관련 있음");
    // F12: a 판정 nobody made is not offered (재검토 0); 보고서 포함 counts include_in_report.
    expect(within(statuses).queryByRole("link", { name: /재검토/ })).toBeNull();
    expect(within(statuses).getByRole("link", { name: /보고서 포함/ }).textContent).toContain("1");
    // the two bookmark-only marks have no verdict to attribute (P2-1).
    const reviewers = await screen.findByRole("list", { name: "검토자" });
    const unnamed = within(reviewers).getByRole("link", { name: /이름 없음/ });
    expect(unnamed.textContent).toContain("1");
    expect(unnamed.getAttribute("href")).toContain("cf=reviewer");
    // 관련 있음 not in the report: a link to exactly those rows.
    expect(within(statuses).getByRole("link", { name: /관련 있음 중 보고서 미포함/ }).textContent).toContain(
      "1",
    );
    const tags = screen.getByRole("list", { name: "태그·북마크" });
    expect(
      within(tags)
        .getByRole("link", { name: /북마크/ })
        .getAttribute("href"),
    ).toBe(`#/case/${RUN}/review/board?tags=%EB%B6%81%EB%A7%88%ED%81%AC`);
    await waitFor(() => expect(within(tags).getByRole("link", { name: /#악성/ })).toBeTruthy());
    const notes = within(tags).getByRole("link", { name: /메모 있음/ });
    expect(notes.getAttribute("href")).toBe(`#/case/${RUN}/review/board?note=1`);
    expect(notes.textContent).toContain("1");
    // 북마크: the count comes from the same source as the link (review rows tagged 북마크),
    // not case.json's bookmark total (4).
    expect(within(tags).getByRole("link", { name: /북마크/ }).textContent).toContain("2");
  });

  it("the report page: checklist, the included items, one primary export, files folded (F16)", async () => {
    setRoute(`#/case/${RUN}/report/outputs`);
    installFetch({
      "/dashboard": () =>
        jsonResponse({
          exports: [
            {
              name: "rapidtriage-case-report.html",
              type: "case-report",
              label: "보고서 (HTML)",
              created_at: "2026-10-12T00:00:00Z",
              size: 10,
              status: "완료",
              download_url: `/api/runs/${RUN}/case-report/file/html`,
            },
            {
              name: "sel-1.zip",
              type: "extract",
              label: "선택 추출",
              created_at: "2026-10-11T00:30:00Z",
              size: null,
              status: "zip 미생성",
              item_count: 3,
              download_url: `/api/runs/${RUN}/extract/sel-1/file`,
            },
          ],
        }),
      "/review-counts": () =>
        jsonResponse({
          by_status: { relevant: 2 },
          include_in_report: 1,
          case_json: { bookmarks: 0, include_in_report: 0 },
          report_candidates: 1,
        }),
      "/case": () => jsonResponse({ exists: false, case: null }),
      "/review-map": () =>
        jsonResponse({
          marks: [
            {
              target_type: "event",
              target_id: "1",
              status: "relevant",
              tags: [],
              note: "송금 직전",
              include_in_report: true,
              // 김검사 set the verdict; 박검사 wrote last (the note / report flag).
              reviewer: "박검사",
              status_by: "김검사",
              status_at: "2026-11-27T03:20:00+00:00",
              updated_at: "2026-11-27T03:28:46+00:00",
              title: "Artifact event: browser-history https://bank.example.test/account",
              path: "C:/Users/a/History",
              timestamp: "2026-10-18T08:02:48Z",
              collection: "timeline",
              kind: "",
              locator: "/events/1",
            },
            {
              target_type: "event",
              target_id: "2",
              status: "relevant",
              tags: [],
              note: "",
              include_in_report: false,
              reviewer: "web-ui",
              status_by: "web-ui",
              status_at: "2026-11-27T03:28:47+00:00",
              updated_at: "2026-11-27T03:28:47+00:00",
              collection: "timeline",
              kind: "",
              locator: "/events/2",
            },
          ],
        }),
      "/output-files": () => jsonResponse({ files: [{ name: "a" }, { name: "b" }] }),
    });
    renderWithClient(<ReportPage />);
    const checklist = await screen.findByTestId("report-checklist");
    await waitFor(() => expect(checklist.textContent).toContain("보고서 포함1건"));
    expect(screen.getByTestId("report-check-left-out").textContent).toContain("1건");
    // X4: inclusion only by an explicit action that names the count.
    expect(screen.getByRole("button", { name: "관련 있음 1건 보고서에 포함" })).toBeTruthy();
    expect(checklist.textContent).toContain("검토자 이름 없는 판정1건");
    const preview = screen.getByRole("table", { name: "보고서에 들어갈 항목" });
    expect(preview.textContent).toContain("browser-history https://bank.example.test/account");
    expect(preview.textContent).not.toContain("Artifact event:");
    expect(within(preview).queryByRole("columnheader", { name: "검토자" })).toBeNull();
    expect(preview.textContent).not.toContain("김검사");
    expect(preview.textContent).toContain("관련 있음");
    expect(preview.textContent).toContain("송금 직전");
    // ONE primary export; the other formats say who they are for.
    expect(screen.getAllByRole("button", { name: /^보고서 내보내기/ })).toHaveLength(1);
    const formats = screen.getByRole("table", { name: "다른 형식" });
    expect(within(formats).getByRole("button", { name: "리뷰어 번들 내보내기" })).toBeTruthy();
    expect(screen.getByText(/만든 사람은 증명하지 않습니다/)).toBeTruthy();
    const history = await screen.findByRole("table", { name: "내보내기 이력" });
    expect(within(history).getAllByRole("row")).toHaveLength(3);
    expect(history.textContent).toContain("zip 미생성 · 3건");
    expect(within(history).getByRole("button", { name: "sel-1.zip 내려받기" })).toBeTruthy();
    // The run's files are folded; the grid mounts only when opened.
    expect(screen.queryByTestId("grid-stub")).toBeNull();
    const summary = await screen.findByText("처리 결과 파일 (2)");
    const details = summary.closest("details") as HTMLDetailsElement;
    details.open = true;
    fireEvent(details, new Event("toggle"));
    expect(await screen.findByTestId("grid-stub")).toBeTruthy();
  });

  it("keeps a hash mismatch visible through review-list failures and announces recovery to an empty list", async () => {
    setRoute(`#/case/${RUN}/report/outputs`);
    useCaseLinks.getState().setLink(RUN, {
      caseId: "linked-case",
      caseNumber: "A-1",
      evidenceCitationId: "e1",
      evidenceNumber: "E-1",
      examiner: "검사",
    });
    let attempts = 0;
    let finishRecovery: ((response: Response) => void) | null = null;
    const recovery = new Promise<Response>((resolve) => {
      finishRecovery = resolve;
    });
    installFetch({
      "/processing-snapshot": () => jsonResponse(linkedSnapshot()),
      "/api/cases/linked-case": () =>
        jsonResponse({ case: { evidence: [{ citation_id: "e1", hash_status: "mismatched" }] } }),
      "/review-map": () => {
        attempts += 1;
        return attempts < 3 ? jsonResponse({ detail: `판정 조회 오류 ${attempts}` }, 503) : recovery;
      },
      "/case": () => jsonResponse({ exists: false }),
      "/review-counts": () =>
        jsonResponse({
          by_status: {},
          include_in_report: 0,
          case_json: { bookmarks: 0, include_in_report: 0 },
          report_candidates: 0,
        }),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(
      <>
        <LiveRegion />
        <ReportPage />
      </>,
    );
    const check = within(screen.getByRole("region", { name: "보고 전 점검" }));
    const preview = within(screen.getByRole("region", { name: /^보고서에 들어갈 항목/ }));
    await check.findByText(/판정 조회 오류 1/);
    await check.findByText(/불일치·실패 1건/, undefined, { timeout: 1_000 });
    expect(check.getByRole("link", { name: "접수에서 확인" }).getAttribute("href")).toContain("/intake");
    expect(preview.queryByText("보고서에 포함한 항목이 없습니다.")).toBeNull();

    fireEvent.click(check.getByRole("button", { name: "다시 불러오기" }));
    await check.findByText(/판정 조회 오류 2/);
    expect(check.getByText(/불일치·실패 1건/)).toBeTruthy();
    expect(preview.queryByText("보고서에 포함한 항목이 없습니다.")).toBeNull();

    fireEvent.click(check.getByRole("button", { name: "다시 불러오기" }));
    await screen.findByText("판정 목록을 다시 불러오는 중입니다.");
    await act(async () => finishRecovery?.(jsonResponse({ marks: [] })));
    await preview.findByText("보고서에 포함한 항목이 없습니다.");
    await screen.findByText("판정 목록을 다시 불러왔습니다.");
    expect(check.getByText(/불일치·실패 1건/)).toBeTruthy();
  });

  it("counts case.json bookmarks once and gives no green hash check for a case without evidence", async () => {
    setRoute(`#/case/${RUN}/report`);
    useCaseLinks.getState().setLink(RUN, {
      caseId: "linked-case",
      caseNumber: "A-1",
      evidenceCitationId: "e1",
      evidenceNumber: "E-1",
      examiner: "검사",
    });
    installFetch({
      "/processing-snapshot": () => jsonResponse(linkedSnapshot()),
      "/api/cases/linked-case": () => jsonResponse({ case: { evidence: [] } }),
      "/review-counts": () =>
        jsonResponse({
          by_status: {},
          include_in_report: 0,
          case_json: { bookmarks: 1, include_in_report: 1 },
          report_candidates: 1,
        }),
      "/case": () =>
        jsonResponse({
          exists: true,
          case: {
            bookmarks: [
              {
                title: "b",
                source_file: "timeline.json",
                pointer: "/events/1",
                review: { include_in_report: true },
              },
            ],
          },
        }),
      "/review-map": () => jsonResponse({ marks: [] }),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(<ReportPage />);
    const check = screen.getByRole("region", { name: "보고 전 점검" });
    await within(check).findByText(/이 중 1건은 case\.json 북마크입니다/);
    expect(check.textContent).toContain("보고서 포함1건");
    const hash = await within(check).findByText("케이스에 등록된 증거가 없어 대조할 해시가 없습니다.");
    expect(hash.closest("[data-state]")?.getAttribute("data-state")).not.toBe("ok");
  });

  it("hunt4 #2: a force-linked run's checklist reads 미검증 like the seal, not the registered match", async () => {
    setRoute(`#/case/${RUN}/report`);
    const evidence = [
      { citation_id: "e1", evidence_number: "E-01", size_bytes: 10, hash_status: "matched" },
      { citation_id: "e2", evidence_number: "E-02", size_bytes: 10, hash_status: "matched" },
    ];
    let forced = true;
    installFetch({
      "/processing-snapshot": () => jsonResponse(linkedSnapshot(forced ? { forced_link: FORCED_LINK } : {})),
      "/api/cases/linked-case": () => jsonResponse({ case: { evidence } }),
      "/review-counts": () =>
        jsonResponse({ by_status: {}, include_in_report: 0, case_json: {}, report_candidates: 0 }),
      "/case": () => jsonResponse({ exists: false }),
      "/review-map": () => jsonResponse({ marks: [] }),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    const view = renderWithClient(<ReportPage />);
    const check = screen.getByRole("region", { name: "보고 전 점검" });
    const sentence = await within(check).findByText(/강제 연결됐습니다/);
    expect(sentence.closest("[data-state]")?.getAttribute("data-state")).toBe("todo");
    expect(check.textContent).not.toContain("대조 일치 2건");
    view.unmount();
    // WHY: own evidence: only the run's item counts (not every evidence item of the case).
    forced = false;
    renderWithClient(<ReportPage />);
    const own = await within(screen.getByRole("region", { name: "보고 전 점검" })).findByText(
      "이 처리 작업의 증거 1건 중 대조 일치 1건",
    );
    expect(own.closest("[data-state]")?.getAttribute("data-state")).toBe("ok");
  });

  it("the report page never says 'all' when the included items exceed the export cap", async () => {
    setRoute(`#/case/${RUN}/report`);
    const included = 5003;
    installFetch({
      "/review-counts": () =>
        jsonResponse({
          by_status: { relevant: included },
          include_in_report: included,
          case_json: { bookmarks: 0, include_in_report: 0 },
          report_candidates: included,
        }),
      "/case": () => jsonResponse({ exists: false, case: null }),
      "/review-map": () =>
        jsonResponse({
          marks: Array.from({ length: included }, (_, index) => ({
            target_type: "event",
            target_id: String(index),
            status: "relevant",
            tags: [],
            note: "",
            include_in_report: true,
            collection: "timeline",
            kind: "",
            locator: `/events/${index}`,
          })),
        }),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(<ReportPage />);
    const preview = await screen.findByTestId("report-preview");
    const section = preview.closest("section") as HTMLElement;
    await waitFor(() => expect(section.textContent).toContain("처음 200건만 보입니다."));
    expect(section.textContent).not.toContain("모두");
    expect(section.textContent).toContain("한 번에 5,000건까지");
    expect(section.textContent).toContain("3건의 보고서 포함을 해제");
  });
});

describe("ProcessPage run load states", () => {
  it("distinguishes loading, error, and missing runId instead of spinning on loading forever", async () => {
    installFetch({
      "/runs/missing-run": () => jsonResponse({ detail: "not found" }, 404),
      "/runs/missing-run/plan": () => jsonResponse({ detail: "not found" }, 404),
      "/runs/missing-run/problems": () => jsonResponse({ problems: [] }),
    });
    setRoute("#/case/missing-run/process");

    useAppStore.setState({ runs: [], runsStatus: "loading" });
    renderWithClient(<ProcessPage />);
    expect(await screen.findByText("처리 작업 정보를 불러오는 중…")).toBeTruthy();
    cleanup();

    useAppStore.setState({ runs: [], runsStatus: "error" });
    renderWithClient(<ProcessPage />);
    const errorBox = screen.getByTestId("process-run-error");
    expect(within(errorBox).getByTestId("error-state").textContent).toContain("불러오지 못했습니다");
    expect(within(errorBox).getByRole("button", { name: "다시 불러오기" })).toBeTruthy();
    expect(screen.queryByText("처리 작업 정보를 불러오는 중…")).toBeNull();
    cleanup();

    useAppStore.setState({ runs: [], runsStatus: "ok" });
    renderWithClient(<ProcessPage />);
    const missingBox = await screen.findByTestId("process-run-missing");
    expect(within(missingBox).getByTestId("error-state").textContent).toContain("찾을 수 없습니다");
    expect(screen.queryByText("처리 작업 정보를 불러오는 중…")).toBeNull();
  });
});
