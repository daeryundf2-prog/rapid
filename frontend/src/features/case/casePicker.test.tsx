import { act, cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunWithProgress } from "../../api/runsProgress";
import { resetAppStore, useAppStore } from "../../state/store";
import { CasePicker, DeleteCaseDialog } from "./CasePicker";
import { Landing } from "./Landing";
import { mockFetch, renderWithQuery } from "./testUtils";

configure({ asyncUtilTimeout: 5000 });

const run = (run_id: string, updated_at: string, root = "D:/ev/evidence") => ({
  run_id,
  status: "completed",
  created_at: "2026-12-24T00:00:00Z",
  updated_at,
  request: { root },
});
const twins = [
  run("aaaaaaaa1111", "2026-12-24T01:10:00Z"),
  run("bbbbbbbb2222", "2026-12-24T02:20:00Z", "E:/other/evidence"),
];
const serverError = () => new Response(JSON.stringify({ detail: "시험용 서버 오류" }), { status: 500 });

beforeEach(() => resetAppStore({ timezone: "utc" }));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("케이스 전환", () => {
  it("tells two runs of the same name apart by time and run id", async () => {
    mockFetch({ "GET /api/runs": { runs: twins }, "GET /api/cases": { cases: [] } });
    renderWithQuery(<CasePicker currentRunId={null} onClose={() => {}} />);
    const list = await screen.findByRole("list", { name: "케이스 없는 처리 작업 목록" });
    const rows = within(list).getAllByRole("listitem");
    expect(rows[0]?.textContent).toContain("마지막 활동 2026-12-24 01:10 · 처리 ID aaaaaaaa");
    expect(rows[1]?.textContent).toContain("마지막 활동 2026-12-24 02:20 · 처리 ID bbbbbbbb");
    expect(within(list).getByRole("button", { name: "evidence (처리 ID bbbbbbbb) 삭제" })).toBeTruthy();
    expect(screen.queryByLabelText("케이스·처리 작업 찾기")).toBeNull();
  });

  it("offers a search field for a long list", async () => {
    const many = Array.from({ length: 30 }, (_, i) =>
      run(`run${String(i).padStart(9, "0")}`, "2026-12-24T01:10:00Z", `D:/ev/노트북_${i}`),
    );
    const item = {
      case_id: "c1",
      case_number: "2026-고단-7",
      name: "횡령",
      evidence_count: 1,
      run_count: 1,
      evidence: [
        {
          citation_id: "e1",
          evidence_number: "E-001",
          display_name: "휴대폰",
          runs: [{ run_id: many[3]?.run_id, exists: true, status: "completed" }],
        },
      ],
    };
    mockFetch({ "GET /api/runs": { runs: many }, "GET /api/cases": { cases: [item] } });
    renderWithQuery(<CasePicker currentRunId={null} onClose={() => {}} />);
    const field = await screen.findByLabelText("케이스·처리 작업 찾기");
    const openers = () => screen.queryAllByRole("button", { name: /완료/ }).length;
    await waitFor(() => expect(openers()).toBe(30));
    fireEvent.change(field, { target: { value: "노트북_17".normalize("NFD") } });
    expect(openers()).toBe(1);
    fireEvent.change(field, { target: { value: "휴대폰" } });
    expect(openers()).toBe(1);
    expect(screen.getByText("2026-고단-7")).toBeTruthy();
    fireEvent.change(field, { target: { value: "없는 이름" } });
    expect(openers()).toBe(0);
    expect(screen.getByText("일치하는 케이스가 없습니다.")).toBeTruthy();
  });

  it("the delete confirmation names the run it removes", () => {
    act(() => useAppStore.setState({ runs: twins as unknown as RunWithProgress[] }));
    mockFetch({});
    renderWithQuery(<DeleteCaseDialog runId="bbbbbbbb2222" currentRunId={null} onClose={() => {}} />);
    const facts = screen.getByLabelText("삭제할 처리 작업").textContent;
    for (const text of ["evidence · 완료", "E:/other/evidence", "2026-12-24 02:20", "bbbbbbbb2222"])
      expect(facts).toContain(text);
  });
});

it("the landing says that case names are missing and reads the case list again on request", async () => {
  act(() => useAppStore.setState({ runs: twins as unknown as RunWithProgress[], runsStatus: "ok" }));
  let fail = true;
  mockFetch({
    "GET /api/cases": () =>
      fail
        ? serverError()
        : {
            cases: [
              {
                case_id: "c1",
                case_number: "2026-고단-7",
                name: "횡령",
                evidence: [{ evidence_number: "E-001", runs: [{ run_id: "bbbbbbbb2222" }] }],
              },
            ],
          },
  });
  renderWithQuery(<Landing />);
  const error = await screen.findByTestId("landing-cases-error");
  expect(error.textContent).toContain("케이스 목록을 불러오지 못해");
  fail = false;
  fireEvent.click(within(error).getByRole("button", { name: "다시 불러오기" }));
  await screen.findByText("2026-고단-7");
  expect(screen.queryByTestId("landing-cases-error")).toBeNull();
});
