// WHY: 접수 keeps the case and evidence cards (사건 정보 · 증거 목록 · 케이스 메모); 처리 설정 스냅샷 · 처리 문제 moved to the 처리 stage.

import { cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunWithProgress } from "../../api/runsProgress";
import { resetAppStore } from "../../state/store";
import { registerCaseCommands } from "../case/commands";
import { useCaseDialogs } from "../case/dialogs";
import { mockFetch, type RecordedCall, renderWithQuery } from "../case/testUtils";
import { ProcessPage } from "../stages/ProcessStage";
import { CaseDashboard } from "./CaseDashboard";
import { CARD_IDS, DEFAULT_COLLAPSED_CARDS } from "./cardCatalog";

const run = {
  run_id: "r1",
  status: "completed",
  created_at: "2026-10-17T00:00:00Z",
  request: { root: "D:/ev/a.E01", mode: "fraud" },
};

const caseDetail = {
  case_id: "case-1",
  case_number: "2026-고단-1234",
  name: "법인 자금 유출",
  case_type: "횡령·배임",
  examiner: "홍길동",
  requester: "서울중앙지검",
  organization: "",
  description: "",
  case_root: "",
  citation_prefix: "2026-고단-1234",
  status: "open",
  created_at: "2026-10-17T00:00:00Z",
  updated_at: "2026-10-17T00:00:00Z",
  evidence_count: 2,
  run_count: 1,
  note_count: 1,
  evidence: [
    {
      citation_id: "2026-고단-1234-EVID-000002",
      evidence_number: "E-10",
      display_name: "b.E01",
      source_type: "e01",
      path: "D:/ev/b.E01",
      size_bytes: 10,
      hash_status: "mismatched",
      hash_status_label: "해시 불일치",
      hash_message: "MD5 기대값 … / 계산값 …",
      hashes: {},
      runs: [],
    },
    {
      citation_id: "2026-고단-1234-EVID-000001",
      evidence_number: "E-2",
      display_name: "a.E01",
      source_type: "e01",
      path: "D:/ev/a.E01",
      size_bytes: 10,
      hash_status: "matched",
      hash_status_label: "해시 일치",
      hash_message: "",
      hashes: { md5: "a" },
      runs: [{ run_id: "r1", exists: true, status: "completed" }],
    },
  ],
};

const snapshotLinked = {
  source: "case-db",
  run_id: "r1",
  case_id: "case-1",
  evidence_citation_id: "2026-고단-1234-EVID-000001",
  captured_at: "2026-10-17T00:00:00Z",
  snapshot: {
    origin: "case-run",
    evidence: { evidence_number: "E-2", path: "D:/ev/a.E01" },
    request: { root: "D:/ev/a.E01", mode: "fraud", read_only: true, max_file_count: 500, case_db: true },
    profile: { keywords: ["송금", "invoice"], artifacts_kinds: ["browser", "eventlog"] },
  },
  case: caseDetail,
  evidence: caseDetail.evidence[1],
};

const problems = {
  run_id: "r1",
  total: 23,
  by_level: { warning: 3, notice: 22 },
  limit: 20,
  groups: [
    {
      reason_id: "row-truncated",
      label_ko: "행 단위 절단 (원문 일부만 보존)",
      level: "warning",
      count: 3,
      steps: [],
      items: [
        {
          source: "warning",
          step: "artifacts-recent-files",
          step_label: "최근 파일·LNK",
          level: "warning",
          message: "행 단위 절단 10행",
        },
      ],
      more: false,
    },
    {
      reason_id: "no-rows",
      label_ko: "수집된 행 없음",
      level: "notice",
      count: 22,
      steps: [],
      items: Array.from({ length: 20 }, (_, i) => ({
        source: "warning",
        step: `artifacts-k${i}`,
        step_label: `수집기 ${i}`,
        level: "notice",
        message: `No k${i} artifact rows were collected.`,
      })),
      more: true,
    },
  ],
  unanalyzed: {
    total: 10,
    groups: [
      {
        reason_id: "parser-partial",
        label_ko: "일부만 읽은 자료",
        count: 3,
        missing_ko: "건너뛴 항목 해석",
      },
      {
        reason_id: "parser-error-corrupt",
        label_ko: "파서 오류 - 파일 손상·형식 불일치",
        count: 6,
        missing_ko: "손상 복구·전용 도구",
      },
      { reason_id: "doc-encrypted", label_ko: "암호 걸린 문서", count: 1, missing_ko: "문서 암호" },
    ],
  },
};

let notes = {
  notes: [
    {
      id: 1,
      case_id: "case-1",
      author: "홍길동",
      text: "압수 목록 확인",
      created_at: "2026-10-17T01:00:00Z",
      updated_at: "2026-10-17T01:00:00Z",
      deleted_at: null,
      deleted_by: "",
    },
  ],
  count: 1,
  deleted_count: 0,
  history_count: 1,
  history: [
    {
      id: 1,
      note_id: 1,
      action: "created",
      actor: "홍길동",
      at: "2026-10-17T01:00:00Z",
      text: "압수 목록 확인",
    },
  ],
};

function routes(linked: boolean) {
  return {
    "GET /api/runs/r1": run,
    "GET /api/runs/r1/processing-snapshot": linked
      ? snapshotLinked
      : {
          source: "run-request",
          run_id: "r1",
          case_id: null,
          evidence_citation_id: null,
          captured_at: "2026-10-17T00:00:00Z",
          snapshot: {
            origin: "run-request",
            request: { root: "D:/ev/a.E01", mode: "fraud", read_only: true },
          },
          case: null,
          evidence: null,
        },
    "GET /api/cases/case-1": { case: caseDetail },
    "GET /api/cases/case-1/notes": () => notes,
    "POST /api/cases/case-1/notes": (call: RecordedCall) => {
      const body = call.body as { text: string; author: string };
      const note = {
        ...notes.notes[0],
        id: 2,
        text: body.text,
        author: body.author,
        created_at: "2026-10-17T02:00:00Z",
      };
      notes = { ...notes, notes: [note as (typeof notes.notes)[0], ...notes.notes], count: 2 };
      return { note };
    },
    "GET /api/runs/r1/problems": problems,
  };
}

// The full suite runs many files in parallel: give async queries room beyond the 1 s default.
configure({ asyncUtilTimeout: 5000 });

const cardOf = (title: string) =>
  screen.getByRole("heading", { name: title }).closest("section") as HTMLElement;

function renderProcess() {
  resetAppStore({ route: { runId: "r1", collection: "process" }, runs: [run as RunWithProgress] });
  renderWithQuery(<ProcessPage />);
}

let unregister: () => void = () => {};
beforeEach(() => {
  unregister = registerCaseCommands({ reportCandidates: 0 });
  window.localStorage.clear();
  // Every card open (a first visit folds all but evidence, problems and the settings summary).
  window.localStorage.setItem("rt.dashboard.layout.v1", JSON.stringify({ collapsed: [], hidden: [] }));
  window.history.replaceState(null, "", "/v2/#/case/r1/intake");
  resetAppStore({ route: { runId: "r1", collection: "intake" } });
});
afterEach(() => {
  unregister();
  cleanup();
  vi.unstubAllGlobals();
  useCaseDialogs.setState({ open: null, target: {} });
});

describe("접수 case cards (Q-X1/Q-X3/Q-X4)", () => {
  it("fills 사건 정보 · 증거 목록 · 케이스 메모 for a case run", async () => {
    const { calls } = mockFetch(routes(true));
    renderWithQuery(<CaseDashboard runId="r1" />);

    await waitFor(() => expect(within(cardOf("사건 정보")).getByText("서울중앙지검")).toBeTruthy());
    expect(screen.getByTestId("case-crumb").textContent).toContain("2026-고단-1234 › E-2 › r1");

    const evidence = cardOf("증거 목록");
    const rows = within(evidence).getAllByRole("row").slice(1);
    // Korean natural order: E-2 before E-10.
    expect(rows.map((row) => within(row).getAllByRole("rowheader")[0]?.textContent)).toEqual(["E-2", "E-10"]);
    // The hash state reads as shape + word from the integrity seal (F8), the server label as tooltip.
    expect(within(rows[1] as HTMLElement).getByText("불일치")).toBeTruthy();
    expect(within(rows[0] as HTMLElement).getByText(/^대조 일치/)).toBeTruthy();
    expect(
      within(rows[0] as HTMLElement).getByRole("link", { name: "증거 E-2 처리 작업 r1 열기" }),
    ).toBeTruthy();
    fireEvent.click(within(evidence).getByRole("button", { name: "증거 E-10 처리 작업 추가" }));
    expect(useCaseDialogs.getState().open).toBe("run-add");
    expect(useCaseDialogs.getState().target).toEqual({
      caseId: "case-1",
      evidenceCitationId: "2026-고단-1234-EVID-000002",
    });
    for (const title of ["처리 설정 스냅샷", "처리 문제"])
      expect(screen.queryByRole("heading", { name: title }), title).toBeNull();

    const memo = cardOf("케이스 메모");
    await waitFor(() => expect(within(memo).getByText("압수 목록 확인")).toBeTruthy());
    expect(within(memo).getByText("홍길동")).toBeTruthy();
    fireEvent.change(within(memo).getByLabelText("새 메모"), { target: { value: "USB 2개 확인" } });
    expect((within(memo).getByLabelText("작성자") as HTMLInputElement).value).toBe("홍길동");
    fireEvent.click(within(memo).getByRole("button", { name: "메모 추가" }));
    await waitFor(() => expect(within(memo).getByText("USB 2개 확인")).toBeTruthy());
    const post = calls.find((call) => call.method === "POST");
    expect(post?.body).toEqual({ text: "USB 2개 확인", author: "홍길동" });
  });

  it("shows 처리 설정 · 처리 문제 and the run ID on the 처리 stage", async () => {
    mockFetch(routes(true));
    renderProcess();
    expect(screen.getByTestId("process-run-id").textContent).toBe("r1");

    const snapshot = await waitFor(() => {
      const section = screen.getByTestId("process-snapshot");
      expect(within(section).getByTestId("snapshot")).toBeTruthy();
      return section;
    });
    expect(within(snapshot).getByText("처리 작업 시작 시 케이스에 고정된 처리 옵션입니다.")).toBeTruthy();
    // One summary line; the 18-row table folds under 설정 전체 보기 (F6) and renders only when open.
    expect(within(snapshot).getByText(/^처리 모드 .+, 수집 항목 2종, 기본 키워드 2개/)).toBeTruthy();
    const details = within(snapshot)
      .getByText(/설정 전체 보기/)
      .closest("details") as HTMLDetailsElement;
    expect(details.open).toBe(false);
    expect(within(snapshot).queryByText("500개")).toBeNull();
    details.open = true;
    fireEvent(details, new Event("toggle"));
    expect(within(snapshot).getByText("500개")).toBeTruthy();
    expect(within(snapshot).getByText("송금, invoice")).toBeTruthy();

    const problemCard = screen.getByTestId("process-problems");
    await waitFor(() => expect(within(problemCard).getByText("수집된 행 없음")).toBeTruthy());
    expect(within(problemCard).getByText("경고 3 · 알림 22")).toBeTruthy();
    const preview = within(problemCard).getByRole("list", { name: "수집된 행 없음 미리보기" });
    expect(within(preview).getAllByRole("listitem")).toHaveLength(20);
    expect(problemCard.textContent).toContain("수집기 0");
    expect(problemCard.textContent).not.toContain("artifacts-");
    expect(within(problemCard).getAllByRole("button", { name: /전체 보기/ })).toHaveLength(1);
    fireEvent.click(within(problemCard).getByRole("button", { name: "수집된 행 없음 전체 보기 (22건)" }));
    expect(useCaseDialogs.getState().target).toMatchObject({ runId: "r1", reasonId: "no-rows" });
  });

  it("puts a broken seal first in 먼저 할 일, re-checks the mismatched evidence, and names an open case's status once", async () => {
    window.localStorage.clear();
    // The run's own evidence is the mismatched E-10 (the seal speaks for the run's evidence).
    const mismatched = "2026-고단-1234-EVID-000002";
    const { calls } = mockFetch({
      ...routes(true),
      "GET /api/runs/r1/processing-snapshot": { ...snapshotLinked, evidence_citation_id: mismatched },
    });
    renderWithQuery(<CaseDashboard runId="r1" />);
    const todo = await screen.findByTestId("dash-todo");
    const first = await within(todo).findByText("증거 무결성이 깨졌습니다: 기대값 불일치 1건");
    expect(first.closest("li")?.getAttribute("data-severity")).toBe("danger");
    // WHY: warnings alone are processing quality, not evidence: nothing about processing on the first screen.
    expect(within(todo).queryByText(/처리 오류/)).toBeNull();
    // review #101 P3-2: [다시 검증] hashes the mismatched evidence itself.
    fireEvent.click(within(todo).getByRole("button", { name: "다시 검증" }));
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.method === "POST" &&
            call.url === `/api/cases/case-1/evidence/${encodeURIComponent(mismatched)}/hash`,
        ),
      ).toBe(true),
    );
    // The head leaves an open case's 진행 중 and number to the crumb and the 사건 정보 card.
    await waitFor(() =>
      expect(within(cardOf("사건 정보")).getByText("사건 상태").nextElementSibling?.textContent).toBe(
        "진행 중",
      ),
    );
    expect(screen.queryByTestId("dash-status")).toBeNull();
    expect(screen.getByTestId("case-crumb").textContent).toContain("2026-고단-1234");
    expect(
      within(cardOf("사건 정보")).getByRole("button", { name: "사건 정보" }).getAttribute("aria-expanded"),
    ).toBe("true");
  });

  it("says 종결 in the head of a closed case", async () => {
    mockFetch({ ...routes(true), "GET /api/cases/case-1": { case: { ...caseDetail, status: "closed" } } });
    renderWithQuery(<CaseDashboard runId="r1" />);
    await waitFor(() => expect(screen.getByTestId("dash-status").textContent).toBe("사건종결"));
  });

  it("does not flag a sibling evidence item's mismatch on this run's 먼저 할 일 (review #101 P1-1 scope)", async () => {
    window.localStorage.clear();
    mockFetch(routes(true));
    renderWithQuery(<CaseDashboard runId="r1" />);
    const todo = await screen.findByTestId("dash-todo");
    await within(todo).findByText("처리 문제를 확인하세요: 경고 3");
    expect(within(todo).queryByText(/증거 무결성이 깨졌습니다/)).toBeNull();
  });

  it("a run without a case keeps working and offers 케이스에 연결 (Q-X2)", async () => {
    mockFetch(routes(false));
    renderWithQuery(<CaseDashboard runId="r1" />);
    const info = await waitFor(() => {
      const section = cardOf("사건 정보");
      expect(within(section).getByTestId("no-case")).toBeTruthy();
      return section;
    });
    expect(within(within(info).getByTestId("no-case")).getByText("케이스 없음")).toBeTruthy();
    expect(within(info).getByRole("button", { name: "케이스에 연결" })).toBeTruthy();
    expect(within(info).getByText(/케이스에 연결하면 증거 목록과 케이스 메모를 쓸 수 있고/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "증거 목록" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "케이스 메모" })).toBeNull();
    expect(screen.queryByTestId("case-crumb")).toBeNull();
  });

  it("a run without a case still shows its request-based settings and problems on the 처리 stage (Q-X2)", async () => {
    mockFetch(routes(false));
    renderProcess();
    await waitFor(() =>
      expect(
        within(screen.getByTestId("process-snapshot")).getByText(
          "케이스 없이 실행된 처리 작업: 처리 작업 요청 기준입니다 (케이스에 고정되지 않음).",
        ),
      ).toBeTruthy(),
    );
    await waitFor(() =>
      expect(within(screen.getByTestId("process-problems")).getByText("수집된 행 없음")).toBeTruthy(),
    );
  });

  it("shows 분석 못 한 데이터 open by default and lists each reason with its missing piece", async () => {
    expect(DEFAULT_COLLAPSED_CARDS).not.toContain("unanalyzed");
    // WHY: 처리 문제 is processing quality, not evidence: it is no longer a 접수 card.
    expect(CARD_IDS as readonly string[]).not.toContain("problems");
    const { calls } = mockFetch(routes(true));
    renderWithQuery(<CaseDashboard runId="r1" />);
    const card = await waitFor(() => cardOf("분석 못 한 데이터"));
    expect(within(card).getByText("10건")).toBeTruthy();
    await waitFor(() => expect(within(card).getByTestId("unanalyzed")).toBeTruthy());
    const list = within(card).getByTestId("unanalyzed");
    expect(within(list).getByText("일부만 읽은 자료")).toBeTruthy();
    expect(within(list).getByText("이유: 건너뛴 항목 해석")).toBeTruthy();
    expect(within(list).getByText("파서 오류 - 파일 손상·형식 불일치")).toBeTruthy();
    expect(within(list).getByText("필요한 것: 손상 복구·전용 도구")).toBeTruthy();
    expect(within(list).getByText("암호 걸린 문서")).toBeTruthy();
    expect(within(list).getByText("필요한 것: 문서 암호")).toBeTruthy();
    expect(calls.some((call) => call.url === "/api/runs/r1/problems?limit=20")).toBe(true);
  });
});
