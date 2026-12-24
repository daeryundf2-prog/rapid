import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { UserActivityPane } from "./UserActivityPane";

const RUN = "run-1";

beforeEach(() => {
  useAppStore.getState().navigate({ runId: RUN, collection: "user-activity", kind: "logon" });
  installFetch({
    "/user-activity/rows": () =>
      jsonResponse({
        run_id: RUN,
        total: 1,
        rows: [
          {
            time: "2026-10-01T09:00:00Z",
            user: "analyst",
            action: "logon",
            target: "WORKSTATION-1",
            direct: true,
            basis: "target_user_name",
            source: "Security.evtx",
          },
        ],
      }),
    "/user-activity": () =>
      jsonResponse({
        run_id: RUN,
        categories: [{ id: "logon", label: "로그온", count: 1, direct_count: 1, inferred_count: 0 }],
      }),
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("UserActivityPane", () => {
  it("exposes role=table and role=cell instead of interactive role=grid on the read-only summary table", async () => {
    renderWithClient(<UserActivityPane />);
    await waitFor(() => expect(screen.getAllByRole("row").length).toBe(2));
    expect(screen.getByRole("table", { name: "사용자 행위 표" })).toBeTruthy();
    expect(screen.queryByRole("grid")).toBeNull();
    expect(screen.getAllByRole("cell").length).toBeGreaterThan(0);
    expect(screen.queryAllByRole("gridcell")).toHaveLength(0);
  });

  it("renders category tabs, switches category via navigate, and refetches rows with action query", async () => {
    const calls = installFetch({
      "/user-activity/rows": (url) => {
        const action = url.searchParams.get("action");
        if (action === "exec") {
          return jsonResponse({
            run_id: RUN,
            total: 1,
            rows: [
              {
                time: "2026-10-01T10:00:00Z",
                user: "bob",
                user_sid: "S-1-5-21-1001",
                action: "exec",
                action_label: "실행",
                target: "powershell.exe",
                app: "PowerShell",
                direct: false,
                basis: "profile_path",
              },
            ],
          });
        }
        return jsonResponse({
          run_id: RUN,
          total: 1,
          rows: [
            {
              time: "2026-10-01T09:00:00Z",
              user: "analyst",
              action: "logon",
              target: "WORKSTATION-1",
              direct: true,
              basis: "target_user_name",
              source: "Security.evtx",
            },
          ],
        });
      },
      "/user-activity": () =>
        jsonResponse({
          run_id: RUN,
          categories: [
            { id: "logon", label: "로그온", count: 1, direct_count: 1, inferred_count: 0 },
            { id: "exec", label: "프로그램 실행", count: 2, direct_count: 1, inferred_count: 1 },
          ],
        }),
    });

    renderWithClient(<UserActivityPane />);
    const logonTab = await screen.findByRole("button", { name: /로그온/ });
    const execTab = screen.getByRole("button", { name: /프로그램 실행/ });
    expect(logonTab.getAttribute("aria-current")).toBe("page");
    expect(execTab.getAttribute("aria-current")).toBeNull();
    expect(screen.getByRole("heading", { level: 2 }).textContent).toBe("사용자 행위 · 로그온");

    fireEvent.click(execTab);
    await waitFor(() => {
      expect(useAppStore.getState().route).toMatchObject({
        runId: RUN,
        collection: "user-activity",
        kind: "exec",
      });
    });
    await waitFor(() => expect(screen.getByText("powershell.exe")).toBeTruthy());
    expect(screen.getByRole("heading", { level: 2 }).textContent).toBe("사용자 행위 · 프로그램 실행");
    expect(calls.some((c) => c.url.includes("/user-activity/rows") && c.url.includes("action=exec"))).toBe(
      true,
    );
    const userCell = screen.getByText("bob").closest('[role="cell"]');
    expect(userCell?.getAttribute("title")).toBe("bob (S-1-5-21-1001)");
    expect(screen.getByText("추정")).toBeTruthy();
  });

  it("says how many rows the table leaves out", async () => {
    installFetch({
      "/user-activity/rows": () =>
        jsonResponse({
          run_id: RUN,
          total: 1200,
          rows: [
            {
              time: "",
              user: "",
              user_sid: null,
              action: "program-presence",
              action_label: "프로그램 존재 흔적(실행 증거 아님)",
              target: "C:\\Tools\\a.exe",
              app: "",
              direct: false,
              basis: "shimcache-schema-entry",
            },
          ],
        }),
      "/user-activity": () => jsonResponse({ run_id: RUN, categories: [] }),
    });
    renderWithClient(<UserActivityPane />);
    expect(await screen.findByText("전체 1,200건 중 1건 표시")).toBeTruthy();
    expect(screen.getByRole("button", { name: "더 불러오기" })).toBeTruthy();
  });

  it("a category without rows is not called 0 while an output could not be read", async () => {
    useAppStore.getState().navigate({ runId: RUN, collection: "user-activity" });
    const none = { direct_count: 0, inferred_count: 0, unknown_count: 0 };
    const unreadable_outputs = [{ kind: "windows-registry", reason: "내용이 잘렸거나 깨졌습니다" }];
    installFetch({
      "/user-activity/rows": () => jsonResponse({ run_id: RUN, total: 0, rows: [], unreadable_outputs }),
      "/user-activity": () =>
        jsonResponse({
          run_id: RUN,
          categories: [
            { id: "document-open", label: "문서 열람", count: 0, ...none },
            { id: "logon", label: "로그온", count: 2, ...none, direct_count: 2 },
          ],
          unreadable_outputs,
        }),
    });
    renderWithClient(<UserActivityPane />);
    expect((await screen.findByRole("button", { name: /문서 열람/ })).textContent).toBe(
      "문서 열람확인 못 함",
    );
    expect(screen.getByRole("button", { name: /로그온/ }).textContent).toContain("2 · 직접 2");
    expect((await screen.findByRole("note")).textContent).toContain("내용이 잘렸거나 깨졌습니다");
  });

  it("shows empty message when category has no rows and surfaces summary/rows API errors", async () => {
    installFetch({
      "/user-activity/rows": () => jsonResponse({ run_id: RUN, total: 0, rows: [] }),
      "/user-activity": () => jsonResponse({ detail: "요약 조회 오류" }, 500),
    });

    renderWithClient(<UserActivityPane />);
    expect(await screen.findByText("요약 조회 오류")).toBeTruthy();
    expect(await screen.findByText("이 범주에는 행이 없습니다.")).toBeTruthy();

    cleanup();
    installFetch({
      "/user-activity/rows": () => jsonResponse({ detail: "행 조회 오류" }, 500),
      "/user-activity": () => jsonResponse({ run_id: RUN, categories: [] }),
    });
    renderWithClient(<UserActivityPane />);
    expect(await screen.findByText("행 조회 오류")).toBeTruthy();
  });

  it("renders nothing when no runId is active", () => {
    useAppStore.getState().navigate({ runId: null, collection: "user-activity" });
    const { container } = renderWithClient(<UserActivityPane />);
    expect(container.firstChild).toBeNull();
  });
});
