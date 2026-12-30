import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { useCaseDialogs } from "../case/dialogs";
import { mockFetch, type RecordedCall, renderWithQuery } from "../case/testUtils";
import { CaseDashboard } from "./CaseDashboard";
import { KEYWORD_COUNT_LIMIT } from "./cards";

const counts = {
  validation_issues: 1,
  outputs: 5,
  artifacts: 125,
  docs: 0,
  files: 30,
  timeline_events: 9,
  review_items: 0,
  indicators: 2,
};

function routes(overrides: Record<string, unknown> = {}) {
  return {
    "GET /api/runs/r1": {
      run_id: "r1",
      status: "completed",
      created_at: "2026-10-11T00:00:00Z",
      updated_at: "2026-10-11T00:05:00Z",
      request: { root: "D:/ev/case1.E01", mode: "fraud" },
      progress: {
        status: "completed",
        started_at: "2026-10-11T00:00:00Z",
        completed_at: "2026-10-11T00:05:00Z",
        completed_stages: [
          { stage: "fingerprint", completed_at: "2026-10-11T00:00:02Z" },
          { stage: "artifacts", completed_at: "2026-10-11T00:01:02Z" },
        ],
        providers: { registry: { status: "completed", duration_ms: 1200, artifact_count: 5 } },
        completed_count: 1,
        total_count: 1,
        error_count: 0,
      },
    },
    "GET /api/runs/r1/summary": { summary: { counts } },
    "GET /api/runs/r1/tree": {
      run_id: "r1",
      root: {},
      questions: [
        { id: "exec", count: 0, rows: { collection: "artifacts", types: ["prefetch-file"] } },
        {
          id: "logon",
          count: 100,
          rows: { collection: "artifacts", kind: "eventlog", types: ["eventlog-logon-session"] },
        },
        { id: "time", count: 9, rows: { collection: "timeline" } },
      ],
      nodes: [
        {
          id: "artifacts",
          label: "아티팩트",
          count: 125,
          collection: "artifacts",
          children: [
            {
              id: "artifacts:eventlog",
              label: "EVTX",
              count: 100,
              collection: "artifacts",
              kind: "eventlog",
            },
            {
              id: "artifacts:browser",
              label: "브라우저",
              count: 25,
              collection: "artifacts",
              kind: "browser",
            },
          ],
        },
      ],
    },
    "GET /api/runs/r1/review-counts": {
      run_id: "r1",
      database: "/o/case.db",
      case_id: "run-r1",
      exists: true,
      by_status: { relevant: 2, excluded: 1 },
      include_in_report: 1,
      case_json: { bookmarks: 4, include_in_report: 0 },
      report_candidates: 1,
    },
    "POST /api/case-db/saved-searches/list": { saved_searches: [{ name: "계좌", keywords: ["bank"] }] },
    "GET /api/runs/r1/dashboard": {
      run_id: "r1",
      completed: true,
      profile: { mode: "fraud", description: "", keywords: ["fraud", "invoice"] },
      evidence_source: {
        path: "D:/ev/case1.E01",
        name: "case1.E01",
        kind: "image",
        image_output: "e01",
        size_bytes: 2 * 1024 ** 3,
        selected_partition: 2,
        partitions: [
          {
            number: 1,
            description: "FAT32",
            filesystem: "fat32",
            size_bytes: 1024 ** 2,
            start_sector: 63,
            byte_offset: 0,
            selected: false,
            recommended: false,
            readable: true,
          },
          {
            number: 2,
            description: "NTFS",
            filesystem: "ntfs",
            size_bytes: 1024 ** 3,
            start_sector: 2048,
            byte_offset: 0,
            selected: true,
            recommended: true,
          },
        ],
      },
      exports: [
        {
          name: "rapidtriage-case-report.pdf",
          type: "case-report",
          label: "보고서 (PDF)",
          created_at: "2026-10-11T01:00:00Z",
          size: 10,
          status: "완료",
          download_url: "/api/runs/r1/case-report/file/pdf",
        },
        {
          name: "sel-1.zip",
          type: "extract",
          label: "선택 추출",
          created_at: "2026-10-11T00:30:00Z",
          size: null,
          status: "zip 미생성",
          item_count: 3,
          download_url: "/api/runs/r1/extract/sel-1/file",
        },
      ],
    },
    "GET /api/runs/r1/case-notes": {
      run_id: "r1",
      examiner: "",
      summary: "",
      updated_at: null,
      exists: false,
    },
    "PUT /api/runs/r1/case-notes": (call: RecordedCall) => ({
      ...(call.body as object),
      updated_at: "2026-10-11T02:00:00Z",
      exists: true,
    }),
    "GET /api/runs/r1/search": (call: RecordedCall) => {
      const keyword = new URL(call.url, "http://x").searchParams.get("keyword");
      if (keyword === "bank") return { summary: { match_count: 0 }, truncated: true };
      return { summary: { match_count: keyword === "invoice" ? KEYWORD_COUNT_LIMIT : 12 } };
    },
    ...overrides,
  };
}

beforeEach(() => {
  window.localStorage.clear();
  // The card tests below read every card: open them all (a first visit folds most, see below).
  window.localStorage.setItem("rt.dashboard.layout.v1", JSON.stringify({ collapsed: [] }));
  window.history.replaceState(null, "", "/v2/#/case/r1/intake");
  resetAppStore({ route: { runId: "r1", collection: "intake" } });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const card = (title: string) => {
  const heading = screen.getByRole("heading", { name: title });
  return heading.closest("section") as HTMLElement;
};

async function renderDashboard(overrides?: Record<string, unknown>) {
  const mock = mockFetch(routes(overrides));
  renderWithQuery(<CaseDashboard runId="r1" />);
  await screen.findByRole("heading", { name: "케이스 요약 노트" });
  return mock;
}

describe("CaseDashboard (접수)", () => {
  it("reads the evidence source card from the run, summary and dashboard payloads", async () => {
    await renderDashboard();
    const evidence = card("증거 소스");
    await waitFor(() => expect(evidence.textContent).toContain("case1.E01"));
    expect(evidence.textContent).toContain("2.0 GB");
    expect(evidence.textContent).toContain("155 (파일 후보 30 + 아티팩트 125)");
    expect(evidence.textContent).toContain("파티션 2 (NTFS, 1.0 GB)");
  });

  it("adds no banner landmark or live region of its own (the shell owns both)", async () => {
    await renderDashboard();
    await waitFor(() => expect(card("증거 소스").textContent).toContain("2.0 GB"));
    expect(document.querySelectorAll("header,[role=banner]")).toHaveLength(0);
    expect(document.querySelectorAll("[aria-live],[role=status],[role=alert]")).toHaveLength(0);
  });

  it("counts keyword hits one at a time and opens the search node", async () => {
    const { calls } = await renderDashboard();
    const keywords = card("키워드 일치");
    await waitFor(() => expect(keywords.textContent).toContain("12"));
    await waitFor(() => expect(keywords.textContent).toContain(`${KEYWORD_COUNT_LIMIT}+`));
    await waitFor(() => expect(keywords.textContent).toMatch(/(?<!\d)0\+/));
    const searches = calls.filter((c) => c.url.startsWith("/api/runs/r1/search"));
    expect(searches.map((c) => new URL(c.url, "http://x").searchParams.get("keyword"))).toEqual([
      "fraud",
      "invoice",
      "bank",
    ]);
    expect(searches.every((c) => c.url.includes(`limit=${KEYWORD_COUNT_LIMIT}`))).toBe(true);

    fireEvent.click(within(keywords).getByRole("button", { name: "invoice 검색 열기" }));
    expect(window.location.hash).toBe("#/case/r1/explore/search?q=invoice");
    fireEvent.click(within(keywords).getByRole("button", { name: "계좌 검색 열기" }));
    expect(window.location.hash).toBe("#/case/r1/explore/search?q=bank");
  });

  it("starts another job for a partition that the run left out", async () => {
    await renderDashboard();
    const evidence = within(card("증거 소스"));
    expect(evidence.queryByRole("button", { name: "파티션 2 처리" })).toBeNull();
    fireEvent.click(evidence.getByRole("button", { name: "파티션 1 처리" }));
    const dialog = useCaseDialogs.getState();
    expect(dialog.open).toBe("run");
    expect(dialog.target.form).toEqual({ root: "D:/ev/case1.E01", mode: "fraud", partitionSector: "63" });
  });

  it("saves the case notes through PUT /case-notes", async () => {
    const { calls } = await renderDashboard();
    const notes = card("케이스 요약 노트");
    fireEvent.change(within(notes).getByLabelText("분석관"), { target: { value: "홍길동" } });
    fireEvent.change(within(notes).getByLabelText("케이스 요약"), { target: { value: "이체 경위" } });
    expect(notes.textContent).toContain("저장하지 않은 변경이 있습니다");
    fireEvent.click(within(notes).getByRole("button", { name: "저장" }));
    await waitFor(() => expect(notes.textContent).toContain("저장됨"));
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.url).toBe("/api/runs/r1/case-notes");
    expect(put?.body).toEqual({ examiner: "홍길동", summary: "이체 경위" });
  });

  it("collapses cards (persisted); a layout stored with hidden cards shows them again", async () => {
    window.localStorage.setItem(
      "rt.dashboard.layout.v1",
      JSON.stringify({ collapsed: [], hidden: ["evidence"] }),
    );
    await renderDashboard();
    expect(card("증거 소스")).toBeTruthy();
    const toggle = within(card("키워드 일치")).getByRole("button", { name: "키워드 일치" });
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(within(card("키워드 일치")).queryByRole("button", { name: /검색 열기/ })).toBeNull();
    expect(JSON.parse(window.localStorage.getItem("rt.dashboard.layout.v1") ?? "{}").collapsed).toEqual([
      "keywords",
    ]);
  });

  it("says once that results come after processing, and leaves the sections without results out", async () => {
    await renderDashboard({
      "GET /api/runs/r1": {
        run_id: "r1",
        status: "running",
        request: { root: "D:/ev/case1.E01", mode: "fraud" },
        progress: { status: "running", stage: "inventory", started_at: "2026-10-11T00:00:00Z" },
      },
      "GET /api/runs/r1/dashboard": {
        run_id: "r1",
        completed: false,
        profile: { mode: "fraud", description: "", keywords: ["fraud"] },
        evidence_source: { path: "D:/ev/case1.E01", name: "case1.E01", kind: "file", partitions: [] },
        exports: [],
      },
    });
    expect(screen.getByTestId("dash-todo").textContent).toContain("처리가 끝나면");
    for (const title of ["브리핑", "사건 개요", "분석 못 한 데이터"])
      expect(screen.queryByRole("heading", { name: title }), title).toBeNull();
    expect(card("키워드 일치").textContent).toContain("끝까지 처리된 작업에서만 셉니다.");
  });

  it.each(["failed", "cancelled", "interrupted"])("a %s run never promises results later", async (status) => {
    await renderDashboard({
      "GET /api/runs/r1": {
        run_id: "r1",
        status,
        request: { root: "D:/ev/case1.E01", mode: "fraud" },
        progress: { status },
      },
    });
    expect(screen.getByTestId("dash-briefing").textContent).toContain(
      "끝까지 처리되지 않아 브리핑이 없습니다.",
    );
    expect(screen.getByTestId("overview-failed")).toBeTruthy();
    expect(card("분석 못 한 데이터")).toBeTruthy();
    expect(screen.getByTestId("intake-pane").textContent).not.toMatch(/끝나면|완료되면/);
  });

  it("a briefing that could not be read says so", async () => {
    await renderDashboard({
      "GET /api/runs/r1/briefing": new Response(JSON.stringify({ detail: "합성 오류" }), { status: 500 }),
    });
    await waitFor(() =>
      expect(screen.getByTestId("dash-briefing").textContent).toContain(
        "브리핑을 불러오지 못했습니다: 합성 오류",
      ),
    );
  });
});

const histogram = {
  total_events: 9,
  parsed_events: 9,
  unparsed_events: 0,
  bucket_seconds: 3600,
  bucket_count: 3,
  range_start: "2026-10-10T00:00:00Z",
  range_end: "2026-10-12T02:00:00Z",
  sources: [],
  buckets: [
    { index: 0, start: "2026-10-10T00:00:00Z", end: "2026-10-10T01:00:00Z", count: 2 },
    { index: 1, start: "2026-10-12T01:00:00Z", end: "2026-10-12T02:00:00Z", count: 6 },
    { index: 2, start: "2026-10-12T02:00:00Z", end: "2026-10-12T03:00:00Z", count: 1 },
  ],
};

const overviewRoutes = {
  "GET /api/runs/r1/timeline-histogram": histogram,
  "GET /api/runs/r1/review-map": {
    marks: [
      { citation_id: "1", status: "relevant", include_in_report: false, collection: "timeline", tags: [] },
      { citation_id: "2", status: "relevant", include_in_report: true, collection: "files", tags: [] },
      { citation_id: "3", status: "excluded", include_in_report: false, collection: "indicators", tags: [] },
    ],
  },
  "GET /api/runs/r1/problems": {
    run_id: "r1",
    total: 6,
    by_level: { error: 2, warning: 3, notice: 1 },
    limit: 20,
    groups: [],
  },
};

describe("CaseDashboard 사건 개요 (F6/F7/F9)", () => {
  beforeEach(() => {
    window.localStorage.clear();
    useAppStore.getState().setTimezone("utc");
  });

  it("opens 사건 정보 and what could not be analysed on a first visit, and folds the detail", async () => {
    await renderDashboard(overviewRoutes);
    const expanded = (title: string) =>
      within(card(title)).getByRole("button", { name: title }).getAttribute("aria-expanded");
    for (const title of ["사건 정보", "분석 못 한 데이터"]) expect(expanded(title), title).toBe("true");
    // WHY: processing quality is not evidence; 처리 문제 and 처리 설정 live on the 처리 stage.
    for (const title of ["처리 문제", "처리 설정", "공개 사항"])
      expect(screen.queryByRole("heading", { name: title }), title).toBeNull();
    for (const title of ["증거 소스", "케이스 요약 노트", "키워드 일치"])
      expect(expanded(title), title).toBe("false");
    // Nothing is written until the examiner changes something.
    expect(window.localStorage.getItem("rt.dashboard.layout.v1")).toBeNull();
  });

  it("says processing problems once, in 먼저 할 일 and not in the head", async () => {
    await renderDashboard(overviewRoutes);
    await within(screen.getByTestId("dash-todo")).findByText(/^처리 문제를 확인하세요: 오류 2/);
    expect(screen.queryByTestId("dash-status")).toBeNull();
  });

  it("lists 먼저 할 일 that apply and routes each to its screen", async () => {
    await renderDashboard(overviewRoutes);
    const todo = screen.getByTestId("dash-todo");
    await within(todo).findByText("판정하지 않은 지표 후보 1건");
    expect(within(todo).getByText(/^처리 문제를 확인하세요: 오류 2/)).toBeTruthy();
    expect(within(todo).getByText("관련 있음 1건이 보고서에 포함되지 않았습니다")).toBeTruthy();
    fireEvent.click(within(todo).getByRole("button", { name: "처리 화면에서 보기" }));
    expect(useAppStore.getState().route.collection).toBe("process");
    fireEvent.click(within(todo).getByRole("button", { name: "지표 후보 열기" }));
    expect(window.location.hash).toBe("#/case/r1/explore/indicators");
    fireEvent.click(within(todo).getByRole("button", { name: "검토 보드에서 보기" }));
    const route = useAppStore.getState().route;
    expect([route.collection, route.status, route.cf]).toEqual([
      "review",
      "relevant",
      [{ col: "report", op: ":", value: "미포함" }],
    ]);
  });

  it("says in one line when nothing needs doing", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1/summary": { summary: { counts: { ...counts, indicators: 0 } } },
      "GET /api/runs/r1/review-map": { marks: [] },
      "GET /api/runs/r1/problems": {
        run_id: "r1",
        total: 4,
        by_level: { notice: 4 },
        limit: 20,
        groups: [],
      },
    });
    const todo = screen.getByTestId("dash-todo");
    await within(todo).findByText(/지금 먼저 할 일이 없습니다/);
    expect(within(todo).queryByRole("listitem")).toBeNull();
  });

  it("shows one card per question and opens that question's list", async () => {
    await renderDashboard(overviewRoutes);
    const overview = screen.getByTestId("dash-overview");
    await within(overview).findByRole("list", { name: "질문별 첫 답" });
    const cards = within(overview).getAllByTestId("overview-figures.button.question");
    const labels = cards.map((c) => c.querySelector(".dash-figure-label")?.textContent);
    expect(labels).toContain("로그인·계정");
    expect(labels).not.toContain("실행 흔적");
    // WHY: Parser artifact row totals and the indicator count (already in 먼저 할 일) answer no question.
    for (const gone of [/^아티팩트 /, /^지표 후보 /, /^타임라인 이벤트 /, /^파일 후보 /]) {
      expect(within(overview).queryByRole("button", { name: gone })).toBeNull();
    }
    // WHY: No execution evidence in this run, and absence is an answer: the name stays in one line and opens its list.
    const none = within(overview).getByText(/^기록 없음:/);
    fireEvent.click(within(none).getByRole("button", { name: "실행 흔적" }));
    expect(window.location.hash).toBe("#/case/r1/explore/artifacts?types=prefetch-file");
    fireEvent.click(within(overview).getByRole("button", { name: /^로그인·계정 / }));
    expect(window.location.hash).toBe("#/case/r1/explore/artifacts/eventlog?types=eventlog-logon-session");
    const busiest = within(overview).getByTestId("overview-figures.button.busiest");
    await waitFor(() => expect(busiest.textContent).toContain("01:00~01:59"));
    expect(busiest.textContent).toContain("10-12 (월) · 6건 (시각이 확정된 9건의 67%)");
    fireEvent.click(busiest);
    const route = useAppStore.getState().route;
    expect([route.collection, route.from]).toEqual(["timeline", "2026-10-12T01:00:00.000Z"]);
    // 판정 3 = 관련 있음 2 + 제외 1, with the breakdown linking to the review board.
    expect(within(overview).getByRole("list", { name: "판정 내역" }).closest("li")?.textContent).toContain(
      "3판정",
    );
    fireEvent.click(within(overview).getByRole("button", { name: "제외 1건 검토 보드에서 열기" }));
    expect(window.location.hash).toBe("#/case/r1/review/board/excluded");
  });

  it("says the busiest time has no zoned events instead of loading forever when every clock is undetermined", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1/timeline-histogram": {
        ...histogram,
        parsed_events: 0,
        bucket_count: 0,
        buckets: [],
        zone_undetermined_events: 9,
      },
    });
    const overview = screen.getByTestId("dash-overview");
    await within(overview).findByRole("list", { name: "질문별 첫 답" });
    const busiest = within(overview).getByTestId("overview-figures.button.busiest");
    await waitFor(() => expect(busiest.textContent).toContain("시간대 미확정 9건만 있음"));
    expect(busiest.textContent).not.toContain("불러오는 중");
    expect((busiest as HTMLButtonElement).disabled).toBe(true);
  });

  it("leaves the verdict breakdown out until the first verdict", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1/review-counts": {
        run_id: "r1",
        database: "/o/case.db",
        case_id: "run-r1",
        exists: true,
        by_status: { unreviewed: 3 },
        include_in_report: 0,
        case_json: { bookmarks: 0, include_in_report: 0 },
        report_candidates: 0,
      },
    });
    const overview = screen.getByTestId("dash-overview");
    await within(overview).findByRole("list", { name: "질문별 첫 답" });
    expect(within(overview).queryByRole("list", { name: "판정 내역" })).toBeNull();
    expect(within(overview).queryByText("판정")).toBeNull();
  });

  it("replaces the numbers with the failure and a way out when processing failed", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1": {
        run_id: "r1",
        status: "failed",
        error: "[Errno 28] No space left on device",
        failure: { code: "disk_full", cause: "남은 공간이 부족합니다.", action: "공간을 비우세요." },
        request: { root: "D:/ev/case1.E01", mode: "fraud" },
        progress: { status: "failed", error_count: 2 },
      },
    });
    const failed = screen.getByTestId("overview-failed");
    expect(failed.textContent).toContain("처리가 실패했습니다");
    expect(within(failed).getByText("남은 공간이 부족합니다.")).toBeTruthy();
    expect(within(failed).getByText("공간을 비우세요.")).toBeTruthy();
    expect(
      within(failed)
        .getByText(/Errno 28/)
        .closest("details")?.open,
    ).toBe(false);
    expect(within(failed).getByTestId("support-file")).toBeTruthy();
    expect(within(failed).getByRole("button", { name: /이어서 실행/ })).toBeTruthy();
    fireEvent.click(within(failed).getByRole("button", { name: "처리 단계 보기" }));
    expect(useAppStore.getState().route.collection).toBe("process");
    expect(screen.getByTestId("dash-status").textContent).toContain("실패");
  });

  it("says a failed or cancelled run has no briefing instead of waiting for processing to end", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1": {
        run_id: "r1",
        status: "cancelled",
        request: { root: "D:/ev/case1.E01", mode: "fraud" },
        progress: { status: "cancelled" },
      },
    });
    const briefing = screen.getByTestId("dash-briefing");
    expect(briefing.textContent).toContain("끝까지 처리되지 않아 브리핑이 없습니다.");
    expect(briefing.textContent).not.toContain("처리가 끝나면");
  });

  it("says the briefing failed to load instead of waiting for processing to end", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1/briefing": () =>
        new Response(JSON.stringify({ detail: "briefing exploded" }), {
          status: 500,
          headers: { "content-type": "application/json" },
        }),
    });
    const briefing = screen.getByTestId("dash-briefing");
    await waitFor(() =>
      expect(briefing.textContent).toContain("브리핑을 불러오지 못했습니다: briefing exploded"),
    );
  });

  it("says an empty run is empty instead of 0 0 0 0", async () => {
    await renderDashboard({
      ...overviewRoutes,
      "GET /api/runs/r1/summary": {
        summary: {
          counts: { ...counts, artifacts: 0, files: 0, timeline_events: 0, indicators: 0, docs: 0 },
        },
      },
    });
    const empty = await screen.findByTestId("overview-empty");
    expect(empty.textContent).toContain("이 처리 작업에서 수집된 항목이 없습니다");
  });
});
