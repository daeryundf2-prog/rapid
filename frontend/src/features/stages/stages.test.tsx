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
import { useExportHistory } from "../case/exports";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { ProcessPage, ProcessPanel } from "./ProcessStage";
import { ReportPage, ReviewPanel } from "./ReviewReportStage";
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
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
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
  it("lists runs and 추가 분석 in the panel; cards run, show progress and link 결과 보기 → to 탐색", async () => {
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
    const extra = within(panel).getByRole("list", { name: "추가 분석" });
    expect(
      within(extra)
        .getAllByRole("link")
        .map((a) => a.textContent?.split("미실행")[0]),
    ).toHaveLength(7);

    const card = await screen.findByTestId("analysis-card-carve");
    await waitFor(() => expect(card.className).toContain("is-selected"));
    await waitFor(() => expect(within(card).getByTestId("analysis-results-link")).toBeTruthy());
    const results = within(card).getByTestId("analysis-results-link");
    expect(results.getAttribute("href")).toBe(`#/case/${RUN}/explore/analysis/carve?id=c1`);
    expect(results.textContent).toContain("7건");
    expect(within(card).getByRole("button", { name: "카빙 실행…" })).toBeTruthy();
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
    expect(screen.getByRole("table", { name: "처리 단계" }).textContent).toContain("파일 목록");
    // Every analysis kind has its card.
    expect(screen.getAllByTestId(/^analysis-card-/)).toHaveLength(7);
  });

  it("panel cards show state, last run and a run button; the plan table reads counts and notes (S8)", async () => {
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
    renderWithClient(
      <>
        <ProcessPanel />
        <ProcessPage />
      </>,
    );
    const panel = screen.getByTestId("process-panel");
    const card = await within(panel).findByTestId("process-analysis-carve");
    await waitFor(() => expect(within(card).getByRole("link").getAttribute("aria-label")).toBe("카빙, 완료"));
    expect(card.textContent).toContain("35건");
    const idle = within(panel).getByTestId("process-analysis-ocr-batch");
    expect(idle.textContent).toContain("미실행");
    expect(idle.textContent).not.toContain("아직 실행하지 않았습니다");
    // Cards come before the run list, each with its own run button.
    const order = within(panel)
      .getAllByRole("heading")
      .map((h) => h.textContent);
    expect(order).toEqual(["추가 분석", "처리 작업"]);
    fireEvent.click(within(card).getByRole("button", { name: "카빙 실행" }));
    await waitFor(() => expect(useAnalysisStore.getState().dialog?.kind).toBe("carve"));

    const table = await screen.findByRole("table", { name: "처리 단계" });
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
  /** WHY: `GET /report-summary` schema: the server's tallies, cap and preview rows (zero unless overridden). */
  const reportSummary = (over: Record<string, unknown> = {}) =>
    jsonResponse({
      run_id: RUN,
      case_id: "c",
      exists: true,
      included: 0,
      included_bookmarks: 0,
      relevant_left_out: 0,
      unnamed: 0,
      unnamed_included: 0,
      reviewers: [],
      max_items: 5000,
      preview: { marks: [], bookmarks: [] },
      ...over,
    });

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
      // WHY: the 판정자 counts are the server's tally of who set a verdict ("" = nobody named).
      "/report-summary": () =>
        reportSummary({ relevant_left_out: 1, reviewers: [{ reviewer: "", count: 1 }] }),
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
    // 판정자 filter: the people who set a verdict (no name → 이름 없음), as a cf= column filter;
    // the two bookmark-only marks have no verdict to attribute (P2-1).
    const reviewers = await screen.findByRole("list", { name: "판정자" });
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
    useExportHistory.setState({
      records: [
        {
          runId: RUN,
          kind: "case-report",
          label: "보고서",
          fileName: "case-report.html",
          at: "2026-10-12T00:00:00Z",
        },
        {
          runId: "other",
          kind: "case-report",
          label: "보고서",
          fileName: "x.html",
          at: "2026-10-12T00:00:00Z",
        },
      ],
    });
    const calls = installFetch({
      "/report-summary": () =>
        reportSummary({
          included: 1,
          relevant_left_out: 1,
          unnamed: 1,
          preview: {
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
            ],
            bookmarks: [],
          },
        }),
      "/case": () => jsonResponse({ exists: false, case: null }),
      "/report-include-relevant/undo": () =>
        jsonResponse({ updated_count: 1, marks: 1, bookmarks: 0, action_id: "a".repeat(32) }),
      "/report-include-relevant": () =>
        jsonResponse({ updated_count: 1, marks: 1, bookmarks: 0, action_id: "a".repeat(32) }),
      "/output-files": () => jsonResponse({ files: [{ name: "a" }, { name: "b" }] }),
    });
    renderWithClient(<ReportPage />);
    const checklist = await screen.findByTestId("report-checklist");
    await waitFor(() => expect(checklist.textContent).toContain("보고서 포함1건"));
    expect(screen.getByTestId("report-check-left-out").textContent).toContain("1건");
    expect(checklist.textContent).toContain("판정자 이름 없는 판정1건");
    // WHY: the page reads the server's verdict tallies; it does not load the whole review list to show them.
    expect(calls.some((call) => call.url.includes("/review-map"))).toBe(false);
    // WHY: X4: a verdict is included only by an explicit action that names the count; the server writes it.
    fireEvent.click(screen.getByRole("button", { name: "관련 있음 1건 보고서에 포함" }));
    // WHY: a bulk write is confirmed with its count first; asking writes no verdict or report flag.
    const confirm = within(screen.getByRole("group", { name: "일괄 포함 확인" }));
    expect(confirm.getByText(/보고서 포함만 바뀝니다/)).toBeTruthy();
    expect(
      calls.some((call) => call.url.includes("/report-include-relevant") && call.method === "POST"),
    ).toBe(false);
    fireEvent.click(confirm.getByRole("button", { name: "1건 포함" }));
    await screen.findByText("관련 있음 1건을 보고서에 포함했습니다.");
    const include = calls.filter(
      (call) => call.url.includes("/report-include-relevant") && call.method === "POST",
    );
    expect(include.map((call) => call.body)).toEqual([{ expected_count: 1, reviewer: "web-ui" }]);
    // WHY: one request with the verdict count: no review list is read and no mark list is sent.
    expect(calls.some((call) => call.url.includes("/review-map") || call.url.includes("/review-batch"))).toBe(
      false,
    );
    // WHY: the write it just did is taken back in one click, by the id the server gave it; verdicts stay.
    fireEvent.click(screen.getByRole("button", { name: "방금 포함한 1건 되돌리기" }));
    await screen.findByText("방금 포함한 1건을 보고서에서 다시 뺐습니다.");
    expect(
      calls.filter((call) => call.url.endsWith("/report-include-relevant/undo")).map((c) => c.body),
    ).toEqual([{ action_id: "a".repeat(32), reviewer: "web-ui" }]);
    expect(screen.queryByRole("button", { name: /되돌리기$/ })).toBeNull();
    const preview = screen.getByRole("table", { name: "보고서에 들어갈 항목" });
    expect(preview.textContent).toContain("browser-history https://bank.example.test/account");
    expect(preview.textContent).not.toContain("Artifact event:");
    // P3-5: the preview carries what the report carries: the stored verdict, no 판정자 column.
    expect(within(preview).queryByRole("columnheader", { name: "판정자" })).toBeNull();
    expect(preview.textContent).not.toContain("김검사");
    expect(preview.textContent).toContain("관련 있음");
    expect(preview.textContent).toContain("송금 직전");
    // ONE primary export; the other formats say who they are for.
    expect(screen.getAllByRole("button", { name: /^보고서 내보내기/ })).toHaveLength(1);
    expect(screen.getByText(/다른 검수자용/)).toBeTruthy();
    const history = screen.getByRole("table", { name: "내보내기 이력" });
    expect(within(history).getAllByRole("row")).toHaveLength(2);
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
      "/api/cases/linked-case": () => jsonResponse({ case: { evidence: [{ hash_status: "mismatched" }] } }),
      "/report-summary": () => {
        attempts += 1;
        return attempts < 3 ? jsonResponse({ detail: `판정 조회 오류 ${attempts}` }, 503) : recovery;
      },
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
    await act(async () => finishRecovery?.(reportSummary()));
    await preview.findByText("보고서에 포함한 항목이 없습니다.");
    await screen.findByText("판정 목록을 다시 불러왔습니다.");
    expect(check.getByText(/불일치·실패 1건/)).toBeTruthy();
  });

  it("shows the server's bookmark share of the total and previews only included bookmarks", async () => {
    setRoute(`#/case/${RUN}/report`);
    installFetch({
      "/report-summary": () =>
        reportSummary({
          included: 1,
          included_bookmarks: 1,
          preview: {
            marks: [],
            bookmarks: [
              { bookmark_id: "included", summary: "보고용 합성 북마크", review: { include_in_report: true } },
            ],
          },
        }),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(<ReportPage />);
    const included = (await screen.findByText("보고서 포함", { exact: true })).closest("li");
    expect(included?.textContent).toContain("보고서 포함1건");
    expect(included?.textContent).toContain("그중 case.json 북마크 1건");
    const preview = screen.getByRole("table", { name: "보고서에 들어갈 항목" });
    expect(within(preview).getByText("보고용 합성 북마크")).toBeTruthy();
    expect(within(preview).getAllByRole("row")).toHaveLength(2);
  });

  it("a left-out count that changed before the click writes nothing, says so and reloads the count", async () => {
    setRoute(`#/case/${RUN}/report`);
    let summaries = 0;
    const calls = installFetch({
      "/report-summary": () => {
        summaries += 1;
        return reportSummary({ included: 0, relevant_left_out: summaries === 1 ? 2 : 3 });
      },
      "/report-include-relevant": () =>
        jsonResponse(
          {
            detail: {
              code: "relevant-count-changed",
              message: "관련 있음 중 보고서 미포함이 2건에서 3건으로 바뀌어 아무것도 바꾸지 않았습니다.",
              expected: 2,
              current: 3,
            },
          },
          409,
        ),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(
      <>
        <LiveRegion />
        <ReportPage />
      </>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "관련 있음 2건 보고서에 포함" }));
    fireEvent.click(screen.getByRole("button", { name: "2건 포함" }));
    expect(
      (await screen.findAllByText(/2건에서 3건으로 바뀌어 아무것도 바꾸지 않았습니다/)).length,
    ).toBeGreaterThan(0);
    expect(
      calls
        .filter((call) => call.url.includes("/report-include-relevant") && call.method === "POST")
        .map((c) => c.body),
    ).toEqual([{ expected_count: 2, reviewer: "web-ui" }]);
    // WHY: the button then names the verdict count the server holds, so the next click is a fresh decision.
    expect(await screen.findByRole("button", { name: "관련 있음 3건 보고서에 포함" })).toBeTruthy();
  });

  it("a 500 bulk-write-committed is a saved include: the tallies reload and its undo is offered", async () => {
    setRoute(`#/case/${RUN}/report`);
    let committed = false;
    let summaries = 0;
    const calls = installFetch({
      "/report-summary": () => {
        summaries += 1;
        return reportSummary(
          committed ? { included: 2, relevant_left_out: 0 } : { included: 0, relevant_left_out: 2 },
        );
      },
      "/report-include-relevant/last": () =>
        jsonResponse({
          action: committed
            ? {
                action_id: "e".repeat(32),
                count: 2,
                marks: 2,
                bookmarks: 0,
                created_at: "2026-12-22T00:00:00Z",
              }
            : null,
        }),
      "/report-include-relevant/undo": () =>
        jsonResponse({ updated_count: 2, marks: 2, bookmarks: 0, action_id: "e".repeat(32) }),
      "/report-include-relevant": () => {
        committed = true;
        return jsonResponse(
          {
            detail: {
              code: "bulk-write-committed",
              message:
                "저장은 끝났지만 마무리 중 오류가 났습니다. 화면을 새로 고쳐 확인하세요. (오류 기록 crash-20261222T000000Z-0a1b2c3d)",
              action_id: "e".repeat(32),
            },
          },
          500,
        );
      },
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(
      <>
        <LiveRegion />
        <ReportPage />
      </>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "관련 있음 2건 보고서에 포함" }));
    fireEvent.click(screen.getByRole("button", { name: "2건 포함" }));
    // WHY: the case DB committed the verdict include; telling the examiner it failed (with no undo) invited a second write.
    const saved = await screen.findAllByText(
      "관련 있음 2건을 보고서에 포함했습니다. 마무리 중 오류가 나 집계와 되돌리기를 다시 읽었습니다. (오류 기록 crash-20261222T000000Z-0a1b2c3d)",
    );
    expect(saved.length).toBeGreaterThan(0);
    expect(screen.queryByText(/포함하지 못했습니다/)).toBeNull();
    expect(document.querySelector(".report-check-message.is-error")).toBeNull();
    await waitFor(() => expect(summaries).toBeGreaterThan(1));
    fireEvent.click(await screen.findByRole("button", { name: "방금 포함한 2건 되돌리기" }));
    await screen.findAllByText("방금 포함한 2건을 보고서에서 다시 뺐습니다.");
    expect(
      calls.filter((call) => call.url.endsWith("/report-include-relevant/undo")).map((c) => c.body),
    ).toEqual([{ action_id: "e".repeat(32), reviewer: "web-ui" }]);
  });

  it("a cancelled confirmation writes nothing; a refused undo says why and offers no second try", async () => {
    setRoute(`#/case/${RUN}/report`);
    const calls = installFetch({
      "/report-summary": () => reportSummary({ included: 0, relevant_left_out: 2 }),
      "/report-include-relevant/undo": () =>
        jsonResponse(
          {
            detail: {
              code: "bulk-action-changed",
              message: "일괄 포함한 항목 중 1건이 그 뒤 다시 바뀌어 아무것도 되돌리지 않았습니다.",
              changed: 1,
            },
          },
          409,
        ),
      "/report-include-relevant": () =>
        jsonResponse({ updated_count: 2, marks: 2, bookmarks: 0, action_id: "b".repeat(32) }),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(
      <>
        <LiveRegion />
        <ReportPage />
      </>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "관련 있음 2건 보고서에 포함" }));
    fireEvent.click(screen.getByRole("button", { name: "취소" }));
    expect(screen.queryByRole("group", { name: "일괄 포함 확인" })).toBeNull();
    expect(
      calls.some((call) => call.url.includes("/report-include-relevant") && call.method === "POST"),
    ).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "관련 있음 2건 보고서에 포함" }));
    fireEvent.click(screen.getByRole("button", { name: "2건 포함" }));
    fireEvent.click(await screen.findByRole("button", { name: "방금 포함한 2건 되돌리기" }));
    expect(
      (await screen.findAllByText(/1건이 그 뒤 다시 바뀌어 아무것도 되돌리지 않았습니다/)).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /되돌리기$/ })).toBeNull();
  });

  it("after a reload the server's last bulk include is still offered for undo, by its id", async () => {
    setRoute(`#/case/${RUN}/report`);
    let undone = false;
    const calls = installFetch({
      "/report-summary": () => reportSummary({ included: 3, relevant_left_out: 0 }),
      "/report-include-relevant/last": () =>
        jsonResponse({
          action: undone
            ? null
            : {
                action_id: "c".repeat(32),
                count: 3,
                marks: 2,
                bookmarks: 1,
                created_at: "2026-12-20T00:00:00Z",
              },
        }),
      "/report-include-relevant/undo": () => {
        undone = true;
        return jsonResponse({ updated_count: 3, marks: 2, bookmarks: 1, action_id: "c".repeat(32) });
      },
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(
      <>
        <LiveRegion />
        <ReportPage />
      </>,
    );
    // WHY: no write happened on this page; the undo comes from the server's record of the last verdict write.
    fireEvent.click(await screen.findByRole("button", { name: "마지막으로 포함한 3건 되돌리기" }));
    expect(
      (await screen.findAllByText("마지막으로 포함한 3건을 보고서에서 다시 뺐습니다.")).length,
    ).toBeGreaterThan(0);
    expect(
      calls.filter((call) => call.url.endsWith("/report-include-relevant/undo")).map((c) => c.body),
    ).toEqual([{ action_id: "c".repeat(32), reviewer: "web-ui" }]);
    await waitFor(() => expect(screen.queryByRole("button", { name: /되돌리기$/ })).toBeNull());
  });

  it("a failed read of the last bulk include is said on the page and can be asked again", async () => {
    setRoute(`#/case/${RUN}/report`);
    let available = false;
    const calls = installFetch({
      "/report-summary": () => reportSummary({ included: 3, relevant_left_out: 0 }),
      "/report-include-relevant/last": () =>
        available
          ? jsonResponse({
              action: {
                action_id: "d".repeat(32),
                count: 3,
                marks: 3,
                bookmarks: 0,
                created_at: "2026-12-20T00:00:00Z",
              },
            })
          : jsonResponse(
              { detail: "판정 목록을 읽지 못했습니다. (오류 기록 crash-20261220T000000Z-0a1b2c3d)" },
              503,
            ),
      "/output-files": () => jsonResponse({ files: [] }),
    });
    renderWithClient(<ReportPage />);
    // WHY: without the notice the page silently showed no undo, as if no bulk verdict change were there to take back.
    const notice = await screen.findByTestId("report-include-relevant-last-error");
    expect(notice.textContent).toContain("마지막 일괄 포함 기록을 확인하지 못해");
    available = true;
    fireEvent.click(within(notice).getByRole("button", { name: "다시 확인" }));
    expect(await screen.findByRole("button", { name: "마지막으로 포함한 3건 되돌리기" })).toBeTruthy();
    expect(screen.queryByTestId("report-include-relevant-last-error")).toBeNull();
    expect(calls.filter((call) => call.url.includes("/report-include-relevant/last")).length).toBe(2);
  });

  it("the report page never says 'all' when the included items exceed the server's export cap", async () => {
    setRoute(`#/case/${RUN}/report`);
    const included = 5003;
    installFetch({
      "/report-summary": () =>
        reportSummary({
          included,
          relevant_left_out: 0,
          preview: {
            marks: Array.from({ length: 200 }, (_, index) => ({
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
            bookmarks: [],
          },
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
    // WHY: the primary export refuses with the same response schema's count and cap, not a separate query's.
    const exportSection = screen.getByRole("region", { name: "내보내기" });
    expect(within(exportSection).getByTestId("disabled-reason").textContent).toContain("5,003건");
  });
});

describe("ProcessPage run load states", () => {
  it("distinguishes loading, error, and missing runId instead of spinning on loading forever", () => {
    installFetch({
      "/runs/missing-run": () => jsonResponse({ detail: "not found" }, 404),
      "/runs/missing-run/plan": () => jsonResponse({ detail: "not found" }, 404),
      "/runs/missing-run/problems": () => jsonResponse({ problems: [] }),
    });
    setRoute("#/case/missing-run/process");

    useAppStore.setState({ runs: [], runsStatus: "loading" });
    renderWithClient(<ProcessPage />);
    expect(screen.getByText("처리 작업 정보를 불러오는 중…")).toBeTruthy();
    cleanup();

    useAppStore.setState({ runs: [], runsStatus: "error" });
    renderWithClient(<ProcessPage />);
    const errorBox = screen.getByTestId("process-run-error");
    expect(within(errorBox).getByRole("alert").textContent).toContain("불러오지 못했습니다");
    expect(within(errorBox).getByRole("button", { name: "다시 불러오기" })).toBeTruthy();
    expect(screen.queryByText("처리 작업 정보를 불러오는 중…")).toBeNull();
    cleanup();

    useAppStore.setState({ runs: [], runsStatus: "ok" });
    renderWithClient(<ProcessPage />);
    const missingBox = screen.getByTestId("process-run-missing");
    expect(within(missingBox).getByRole("alert").textContent).toContain("찾을 수 없습니다");
    expect(screen.queryByText("처리 작업 정보를 불러오는 중…")).toBeNull();
  });
});
