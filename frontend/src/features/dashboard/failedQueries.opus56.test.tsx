import { act, cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { mockFetch, type RecordedCall, renderWithQuery } from "../case/testUtils";
import { CaseDashboard } from "./CaseDashboard";
import { CaseNotesCard } from "./cards";
import { CaseMemoCard } from "./caseCards";
import { formatDuration, stageRows } from "./model";

configure({ asyncUtilTimeout: 5000 });

const fail = (detail = "서버 오류") =>
  new Response(JSON.stringify({ detail }), {
    status: 500,
    headers: { "content-type": "application/json" },
  });

const COUNTS = {
  validation_issues: 0,
  outputs: 5,
  artifacts: 10,
  docs: 0,
  files: 3,
  timeline_events: 0,
  review_items: 0,
  indicators: 0,
};

function routes(overrides: Record<string, unknown> = {}) {
  return {
    "GET /api/runs/r1": {
      run_id: "r1",
      status: "completed",
      created_at: "2026-10-11T00:00:00Z",
      updated_at: "2026-10-11T00:05:00Z",
      request: { root: "/ev/synthetic", mode: "fraud" },
      progress: { status: "completed", error_count: 0 },
    },
    "GET /api/runs/r1/summary": { summary: { counts: COUNTS } },
    "GET /api/runs/r1/tree": { run_id: "r1", root: {}, nodes: [] },
    "GET /api/runs/r1/review-counts": {
      run_id: "r1",
      database: "/o/case.db",
      case_id: "run-r1",
      exists: true,
      by_status: {},
      include_in_report: 0,
      case_json: { bookmarks: 0, include_in_report: 0 },
      report_candidates: 0,
    },
    "GET /api/runs/r1/review-map": { marks: [] },
    "GET /api/runs/r1/problems": { run_id: "r1", total: 0, by_level: {}, limit: 20, groups: [] },
    "GET /api/runs/r1/briefing": { run_id: "r1", completed: true, lines: [] },
    "GET /api/runs/r1/processing-snapshot": { source: "run-request", run_id: "r1", snapshot: {} },
    "GET /api/runs/r1/dashboard": {
      run_id: "r1",
      completed: true,
      profile: { mode: "fraud", description: "", keywords: [] },
      evidence_source: { path: "/ev/synthetic", name: "synthetic", kind: "folder", partitions: [] },
      exports: [],
    },
    "GET /api/runs/r1/case-notes": { run_id: "r1", examiner: "", summary: "", updated_at: null },
    "GET /api/runs/r1/issues": { issues: [], count: 0 },
    "POST /api/case-db/saved-searches/list": { saved_searches: [] },
    ...overrides,
  };
}

async function renderDashboard(overrides: Record<string, unknown> = {}) {
  const mock = mockFetch(routes(overrides));
  renderWithQuery(<CaseDashboard runId="r1" />);
  await screen.findByTestId("dash-todo");
  return mock;
}

const card = (title: string) =>
  screen.getByRole("heading", { name: title }).closest("section") as HTMLElement;

beforeEach(() => {
  window.localStorage.clear();
  window.localStorage.setItem("rt.dashboard.layout.v1", JSON.stringify({ collapsed: [], hidden: [] }));
  window.history.replaceState(null, "", "/v2/#/case/r1/intake");
  resetAppStore({ route: { runId: "r1", collection: "intake" } });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("먼저 할 일 never claims a check that failed", () => {
  it.each([
    ["처리 문제", "GET /api/runs/r1/problems"],
    ["판정 목록", "GET /api/runs/r1/review-map"],
    ["지표 후보", "GET /api/runs/r1/summary"],
    ["케이스 연결", "GET /api/runs/r1/processing-snapshot"],
  ])("%s 조회 실패", async (name, route) => {
    await renderDashboard({ [route]: () => fail() });
    const todo = screen.getByTestId("dash-todo");
    await waitFor(() => expect(todo.textContent).not.toContain("확인하는 중입니다"));
    expect(todo.textContent).not.toContain("지금 먼저 할 일이 없습니다");
    expect(todo.textContent).toContain(name);
    expect(todo.textContent).toContain("확인하지 못했습니다");
  });

  it("케이스 증거 조회 실패는 '케이스에 연결되지 않아'가 아니다", async () => {
    await renderDashboard({
      "GET /api/runs/r1/processing-snapshot": {
        source: "case-db",
        run_id: "r1",
        case_id: "case-1",
        evidence_citation_id: "E1",
        snapshot: {},
      },
      "GET /api/cases/case-1": () => fail(),
    });
    const todo = screen.getByTestId("dash-todo");
    await waitFor(() => expect(todo.textContent).toContain("증거 해시"));
    expect(todo.textContent).not.toContain("케이스에 연결되지 않아");
    expect(todo.textContent).toContain("확인하지 못했습니다");
  });

  it("keeps the todo items it could count and still names the failed check", async () => {
    await renderDashboard({
      "GET /api/runs/r1/problems": {
        run_id: "r1",
        total: 2,
        by_level: { error: 2 },
        limit: 20,
        groups: [],
      },
      "GET /api/runs/r1/review-map": () => fail(),
    });
    const todo = screen.getByTestId("dash-todo");
    await within(todo).findByText("처리 오류 2건이 있습니다");
    await waitFor(() => expect(todo.textContent).toContain("확인하지 못했습니다"));
  });
});

describe("failed queries are not 'none'", () => {
  it("브리핑 실패", async () => {
    await renderDashboard({ "GET /api/runs/r1/briefing": () => fail("브리핑 오류") });
    const briefing = screen.getByTestId("dash-briefing");
    await waitFor(() => expect(briefing.textContent).toContain("브리핑 오류"));
    expect(briefing.textContent).not.toContain("처리가 끝나면");
  });

  it("키워드: 저장 검색·프로필 조회 실패", async () => {
    await renderDashboard({ "POST /api/case-db/saved-searches/list": () => fail("저장 검색 오류") });
    await waitFor(() => expect(card("키워드 일치").textContent).toContain("저장 검색 오류"));
    expect(card("키워드 일치").textContent).not.toContain("키워드가 없습니다");
    cleanup();
    await renderDashboard({ "GET /api/runs/r1/dashboard": () => fail("대시보드 오류") });
    await waitFor(() => expect(card("키워드 일치").textContent).toContain("대시보드 오류"));
    expect(card("키워드 일치").textContent).not.toContain("키워드가 없습니다");
  });

  it("증거 목록·케이스 메모: 케이스 연결 조회 실패", async () => {
    await renderDashboard({ "GET /api/runs/r1/processing-snapshot": () => fail("연결 오류") });
    await waitFor(() => expect(card("사건 정보").textContent).toContain("연결 오류"));
    for (const title of ["증거 목록", "케이스 메모"]) {
      expect(card(title).textContent, title).toContain("연결 오류");
      expect(card(title).textContent, title).not.toContain("케이스에 연결하면");
    }
  });

  it("검증 이슈 조회 실패", async () => {
    await renderDashboard({ "GET /api/runs/r1/issues": () => fail("이슈 오류") });
    await waitFor(() => expect(card("케이스 처리 세부").textContent).toContain("이슈 오류"));
  });

  it("날짜별 활동: 요약 조회가 실패하면 불러오는 중에 머물지 않는다", async () => {
    await renderDashboard({ "GET /api/runs/r1/summary": () => fail("요약 오류") });
    const activity = screen.getByTestId("dash-activity");
    await waitFor(() => expect(activity.textContent).toContain("요약 오류"));
    expect(activity.textContent).not.toContain("불러오는 중");
  });
});

describe("키워드 일치 counts what the row opens", () => {
  it("sends every term of a saved search, phrases unquoted, with its sources", async () => {
    const { calls } = await renderDashboard({
      "POST /api/case-db/saved-searches/list": {
        saved_searches: [{ name: "자금", keywords: ["송금", "차명 계좌"], sources: ["documents"] }],
      },
      "GET /api/runs/r1/search": (call: RecordedCall) => {
        const terms = new URL(call.url, "http://x").searchParams.getAll("keyword");
        return { summary: { match_count: terms.join("|") === "송금|차명 계좌" ? 7 : 0 } };
      },
    });
    await waitFor(() =>
      expect(within(card("키워드 일치")).getByRole("row", { name: /자금/ }).textContent).toContain("7"),
    );
    const url = calls.find((c) => c.url.startsWith("/api/runs/r1/search"))?.url as string;
    expect(new URL(url, "http://x").searchParams.getAll("source")).toEqual(["documents"]);
  });

  it("a profile phrase opens as the phrase it counted", async () => {
    await renderDashboard({
      "GET /api/runs/r1/dashboard": {
        run_id: "r1",
        completed: true,
        profile: { mode: "fraud", description: "", keywords: ["wire transfer"] },
        evidence_source: { kind: "folder" },
        exports: [],
      },
      "GET /api/runs/r1/search": (call: RecordedCall) => {
        const terms = new URL(call.url, "http://x").searchParams.getAll("keyword");
        return { summary: { match_count: terms.join("|") === "wire transfer" ? 3 : 0 } };
      },
    });
    const row = await within(card("키워드 일치")).findByRole("row", { name: /wire transfer/ });
    await waitFor(() => expect(row.textContent).toContain("3"));
    fireEvent.click(within(row).getByRole("button"));
    expect(useAppStore.getState().route.q).toBe('"wire transfer"');
  });
});

describe("text typed while a save is in flight", () => {
  function deferred() {
    let resolve!: (value: Response) => void;
    const promise = new Promise<Response>((done) => {
      resolve = done;
    });
    return { promise, resolve };
  }
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

  it("케이스 요약 노트 keeps it and stays unsaved", async () => {
    const reply = deferred();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => reply.promise),
    );
    renderWithQuery(<CaseNotesCard runId="r1" notes={undefined} />);
    const box = screen.getByLabelText("케이스 요약") as HTMLTextAreaElement;
    fireEvent.change(box, { target: { value: "첫 문장" } });
    fireEvent.click(screen.getByRole("button", { name: "저장" }));
    await screen.findByRole("button", { name: "저장 중…" });
    fireEvent.change(box, { target: { value: "첫 문장 이어 쓴 문장" } });
    await act(async () => {
      reply.resolve(json({ examiner: "", summary: "첫 문장", updated_at: "2026-10-11T02:00:00Z" }));
    });
    await screen.findByRole("button", { name: "저장" });
    expect(box.value).toBe("첫 문장 이어 쓴 문장");
    expect(screen.getByText("저장하지 않은 변경이 있습니다")).toBeTruthy();
  });

  const memo = {
    id: 1,
    case_id: "case-1",
    author: "분석관",
    text: "기존 메모",
    created_at: "2026-10-11T00:00:00Z",
    updated_at: "2026-10-11T00:00:00Z",
    deleted_at: null,
    deleted_by: "",
  };

  it("새 케이스 메모 keeps it", async () => {
    const reply = deferred();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => reply.promise),
    );
    renderWithQuery(
      <CaseMemoCard
        caseId="case-1"
        examiner="분석관"
        notes={{ notes: [], count: 0, deleted_count: 0, history: [] }}
      />,
    );
    const box = screen.getByLabelText("새 메모") as HTMLTextAreaElement;
    fireEvent.change(box, { target: { value: "메모 1" } });
    fireEvent.click(screen.getByRole("button", { name: "메모 추가" }));
    await screen.findByRole("button", { name: "추가 중…" });
    fireEvent.change(box, { target: { value: "메모 2 작성 중" } });
    await act(async () => {
      reply.resolve(json({ note: memo }));
    });
    await waitFor(() => expect(screen.queryByRole("button", { name: "추가 중…" })).toBeNull());
    expect(box.value).toBe("메모 2 작성 중");
  });

  it("케이스 메모 삭제 실패를 보여 준다", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => fail("삭제 권한 없음")),
    );
    renderWithQuery(
      <CaseMemoCard
        caseId="case-1"
        examiner="분석관"
        notes={{ notes: [memo], count: 1, deleted_count: 0, history: [] }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: /메모 삭제/ }));
    await waitFor(() => expect(screen.getByTestId("case-memo").textContent).toContain("삭제 권한 없음"));
  });
});

describe("processing stages of a run that ended early", () => {
  const progress = (status: string) => ({
    status,
    stage: "artifacts",
    started_at: "2026-10-01T00:00:00Z",
    stage_started_at: "2026-10-01T00:00:02Z",
    completed_stages: [{ stage: "fingerprint", completed_at: "2026-10-01T00:00:02Z" }],
  });

  it("keeps a running stage running, but never for an interrupted or cancelled run", () => {
    const now = Date.parse("2026-10-06T00:00:02Z");
    expect(stageRows(progress("running"), now).at(-1)).toMatchObject({
      stage: "artifacts",
      state: "running",
    });
    for (const status of ["interrupted", "cancelled"]) {
      const last = stageRows(progress(status), now).at(-1);
      expect(last, status).toMatchObject({ stage: "artifacts", state: "stopped", durationMs: null });
    }
  });

  it("formats durations without 60초", () => {
    expect(formatDuration(59_960)).toBe("1분 0초");
    expect(formatDuration(119_700)).toBe("2분 0초");
    expect(formatDuration(3_599_700)).toBe("1시간 0분");
  });
});
