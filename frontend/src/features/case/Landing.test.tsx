import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { authToken, clearAuthToken } from "../../api/client";
import type { RunWithProgress } from "../../api/runsProgress";
import { TokenGate } from "../../app/TokenGate";
import { useAppStore } from "../../state/store";
import { registerCaseCommands } from "./commands";
import { useCaseDialogs } from "./dialogs";
import { caseIndex, LANDING_RECENT_COUNT, Landing, NO_CASE_LABEL, recentCaseRow } from "./Landing";
import { mockFetch, renderWithQuery } from "./testUtils";

afterEach(() => {
  cleanup();
  useAppStore.setState({ runs: [], runsStatus: "loading" });
  vi.unstubAllGlobals();
});

describe("landing card (visual-polish S10)", () => {
  it("without a token the card asks for it (the token field lives inside the card)", () => {
    const onSaved = vi.fn();
    render(<TokenGate onSaved={onSaved} />);
    const card = screen.getByRole("region", { name: "Rapid" });
    const field = screen.getByLabelText("API 토큰");
    expect(card.contains(field)).toBe(true);
    expect(screen.getByRole("main").contains(card)).toBe(true);
    // No start actions until connected.
    expect(screen.queryByRole("button", { name: "샘플" })).toBeNull();
    fireEvent.change(field, { target: { value: "  tok-123  " } });
    fireEvent.click(screen.getByRole("button", { name: "연결" }));
    expect(onSaved).toHaveBeenCalledTimes(1);
    expect(authToken()).toBe("tok-123");
    clearAuthToken();
  });

  it("lists the newest cases first, at most LANDING_RECENT_COUNT, each linking to its 접수", () => {
    const runs = Array.from({ length: LANDING_RECENT_COUNT + 2 }, (_, i) => ({
      run_id: `run-${i}aaaaaaa`,
      status: "completed",
      created_at: `2026-10-0${i + 1}T00:00:00Z`,
      request: { root: `C:/ev/case${i}`, mode: "fraud" },
    }));
    useAppStore.setState({ runs: runs as unknown as RunWithProgress[] });
    renderWithQuery(<Landing />);
    const links = screen.getAllByRole("link");
    expect(links).toHaveLength(LANDING_RECENT_COUNT);
    expect(links[0]?.textContent).toContain(`case${LANDING_RECENT_COUNT + 1}`);
    expect(links[0]?.getAttribute("href")).toBe(`#/case/run-${LANDING_RECENT_COUNT + 1}aaaaaaa/intake`);
    fireEvent.click(screen.getByRole("button", { name: "더 보기 (2개)" }));
    expect(screen.getAllByRole("link")).toHaveLength(LANDING_RECENT_COUNT + 2);
    fireEvent.click(screen.getByRole("button", { name: "접기" }));
    expect(screen.getAllByRole("link")).toHaveLength(LANDING_RECENT_COUNT);
  });

  it("the summary of the newest run says 처리 완료 only when nothing is left undone", async () => {
    mockFetch({ "GET /api/runs/r1/summary": { generated_at: "2026-12-28T00:00:00Z", summary: {} } });
    const show = (plan_outcome: string) =>
      act(() =>
        useAppStore.setState({
          runs: [
            { run_id: "r1", status: "completed", plan_outcome, created_at: "2026-12-28T00:00:00Z" },
          ] as unknown as RunWithProgress[],
        }),
      );
    renderWithQuery(<Landing />);
    show("partial");
    await waitFor(() =>
      expect(screen.getByTestId("processing-summary").textContent).toContain("일부 완료 ·"),
    );
    expect(screen.getByTestId("processing-summary").textContent).not.toContain("처리 완료");
    show("complete");
    expect(screen.getByTestId("processing-summary").textContent).toContain("처리 완료 2026-");
  });

  it("start actions: 케이스 만들기 first, the quick run labelled 케이스 없이 바로 처리 (E1)", () => {
    const unregister = registerCaseCommands({ reportCandidates: undefined });
    renderWithQuery(<Landing />);
    const names = screen
      .getAllByRole("button")
      .map((button) => button.textContent?.trim())
      .filter(Boolean);
    expect(names.slice(0, 5)).toEqual([
      "케이스 만들기",
      "케이스 열기",
      "케이스 없이 바로 처리",
      "사건 파일 가져오기",
      "샘플",
    ]);
    unregister();
  });

  it("each recent row leads with the case number and name, then activity, then the evidence (F29)", async () => {
    mockFetch({
      "GET /api/cases": {
        cases: [
          {
            case_id: "c1",
            case_number: "2026-1",
            name: "회계 부정 내부 감사: 재무팀 공용 PC 두 대와 메일함 사본",
            evidence: [{ citation_id: "e1", evidence_number: "E-01", runs: [{ run_id: "run-linked01" }] }],
          },
        ],
      },
    });
    useAppStore.setState({
      runs: [
        {
          run_id: "run-linked01",
          status: "completed",
          created_at: "2026-10-02T00:00:00Z",
          request: { root: "C:/a", mode: "fraud" },
          direct_read: { placeholders: 3, files_read: 1, bytes_read: 10, read_errors: 0, short_reads: 0 },
        },
        {
          run_id: "run-loose001",
          status: "completed",
          created_at: "2026-10-01T00:00:00Z",
          request: { root: "C:/received/runs/1/원본 없음/b" },
          received_sha256: "ab",
        },
      ] as unknown as RunWithProgress[],
    });
    renderWithQuery(<Landing />);
    await waitFor(() =>
      expect(screen.getAllByRole("link")[0]?.querySelector(".landing-case-number")?.textContent).toBe(
        "2026-1",
      ),
    );
    const first = screen.getAllByRole("link")[0] as HTMLElement;
    const title = first.querySelector(".landing-case-title") as HTMLElement;
    // The title is the row's first child: number, then the whole name (wraps, no ellipsis).
    expect(first.firstElementChild).toBe(title);
    expect(title.textContent).toBe("2026-1회계 부정 내부 감사: 재무팀 공용 PC 두 대와 메일함 사본");
    expect(first.querySelector(".landing-case-meta")?.textContent).toContain("마지막 활동");
    expect(first.querySelector(".landing-case-meta")?.textContent).toContain("문서·부정 조사");
    expect(first.querySelector(".landing-case-evidence")?.textContent).toContain("E-01");
    expect(first.querySelector(".landing-case-meta")?.textContent).toContain("직접 읽기");
    expect(screen.getAllByRole("link")[1]?.querySelector(".landing-case-meta")?.textContent).not.toContain(
      "직접 읽기",
    );
    expect(screen.getAllByRole("link")[1]?.querySelector(".landing-case-title")?.textContent).toBe(
      "케이스 미지정b",
    );
    expect(first.querySelector(".landing-case-evidence")?.textContent).toContain("C:/a");
    const received = screen.getAllByRole("link")[1] as HTMLElement;
    expect(received.querySelector(".landing-case-evidence")?.textContent).toBe("b (이 PC에 없음)");
    expect(received.outerHTML).not.toContain("원본 없음");
  });

  it("recentCaseRow: a case named like its number shows the evidence folder; the last update orders", () => {
    const index = caseIndex([
      {
        case_number: "2026-7",
        name: "2026-7",
        evidence: [{ evidence_number: "E-02", runs: [{ run_id: "r1" }] }],
      },
    ] as never);
    const row = recentCaseRow(
      {
        run_id: "r1",
        created_at: "2026-10-01T00:00:00Z",
        updated_at: "2026-10-03T00:00:00Z",
        request: { root: "/ev/disk-a/" },
      },
      index,
    );
    expect(row).toEqual({
      number: "2026-7",
      name: "disk-a",
      evidence: "E-02",
      activeAt: "2026-10-03T00:00:00Z",
      mode: "",
    });
    // Case list still loading: no number yet rather than a wrong "케이스 없음".
    expect(recentCaseRow({ run_id: "r9", request: { root: "/x/y" } }, null).number).toBe("");
    expect(recentCaseRow({ run_id: "r9", request: { root: "/x/y" } }, index).number).toBe(NO_CASE_LABEL);
  });

  it("one primary start; 열기 · 빠른 처리 작업 · 샘플 are one quieter group", () => {
    const unregister = registerCaseCommands({ reportCandidates: undefined });
    renderWithQuery(<Landing />);
    expect(screen.getByTestId("landing-create").className).toContain("primary");
    const group = screen.getByRole("group", { name: "다른 시작 방법" });
    for (const id of ["landing-open", "landing-run", "landing-sample"]) {
      const button = screen.getByTestId(id);
      expect(group.contains(button)).toBe(true);
      expect(button.className).not.toContain("primary");
    }
    unregister();
  });

  it("with no cases says how to start", () => {
    useAppStore.setState({ runs: [], runsStatus: "ok" });
    renderWithQuery(<Landing />);
    expect(screen.getByText(/아직 케이스가 없습니다/)).toBeTruthy();
  });

  it("distinguishes loading and error states from an empty case list", () => {
    useAppStore.setState({ runs: [], runsStatus: "loading" });
    renderWithQuery(<Landing />);
    expect(screen.getByTestId("landing-recent-loading").textContent).toContain("불러오는 중");
    expect(screen.queryByText(/아직 케이스가 없습니다/)).toBeNull();
    cleanup();

    useAppStore.setState({ runs: [], runsStatus: "error" });
    renderWithQuery(<Landing />);
    expect(screen.getByTestId("error-state").textContent).toContain("불러오지 못했습니다");
    expect(screen.getByRole("button", { name: "다시 불러오기" })).toBeTruthy();
    expect(screen.queryByText(/아직 케이스가 없습니다/)).toBeNull();
  });

  it("each recent case can be removed from the list without opening it", () => {
    useCaseDialogs.setState({ open: null, deleteRunId: null });
    useAppStore.setState({
      runs: [
        {
          run_id: "run-1aaaaaaa",
          status: "completed",
          created_at: "2026-10-01T00:00:00Z",
          request: { root: "C:/ev/case1", mode: "fraud" },
        },
      ] as unknown as RunWithProgress[],
    });
    renderWithQuery(<Landing />);
    const remove = screen.getByRole("button", { name: /목록에서 지우기$/ });
    // Outside the link, so clicking it never navigates into the case.
    expect(screen.getByRole("link").contains(remove)).toBe(false);
    expect(remove.getAttribute("title")).toBe("목록에서 지우기");
    fireEvent.click(remove);
    expect(useCaseDialogs.getState()).toMatchObject({ open: "delete", deleteRunId: "run-1aaaaaaa" });
  });

  it("a queued or running run is not offered for removal; the reason is its tooltip, not a loose line (D30-12)", () => {
    useCaseDialogs.setState({ open: null, deleteRunId: null });
    useAppStore.setState({
      runs: [
        {
          run_id: "run-2bbbbbbb",
          status: "running",
          created_at: "2026-10-02T00:00:00Z",
          request: { root: "C:/ev/b" },
        },
      ] as unknown as RunWithProgress[],
    });
    renderWithQuery(<Landing />);
    const remove = screen.getByRole("button", { name: /목록에서 지우기$/ });
    expect(remove.getAttribute("aria-disabled")).toBe("true");
    expect(remove.getAttribute("title")).toBe("실행 중인 처리 작업은 먼저 취소해야 합니다");
    expect(screen.getByText("실행 중인 처리 작업은 먼저 취소해야 합니다").className).toBe("visually-hidden");
    fireEvent.click(remove);
    expect(useCaseDialogs.getState()).toMatchObject({ open: null, deleteRunId: null });
  });
});
