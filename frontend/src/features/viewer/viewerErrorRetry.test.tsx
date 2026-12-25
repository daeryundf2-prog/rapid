import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { InstalledProgramsPane } from "../installed-programs/InstalledProgramsPane";
import { UserActivityPane } from "../user-activity/UserActivityPane";
import { ViewerBody } from "./ViewerBody";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("error alerts, retry buttons, and loading states (review #33)", () => {
  it("ViewerBody renders role=alert with a retry button on preview and hex+metadata errors", () => {
    const onRetry = vi.fn();
    const baseProps = {
      target: {
        runId: "run-1",
        ref: { collection: "files" as const, locator: "/candidates/0" },
        sourcePath: "C:/evidence/a.bin",
      },
      resolving: false,
      highlight: undefined,
      previewState: { status: "error" as const, data: null, error: "미리보기 실패" },
      metadata: null,
      metadataError: null,
      hashBusy: false,
      row: null,
      terms: [],
      onComputeHash: vi.fn(),
      onOpenHex: vi.fn(),
      onOpenPath: vi.fn(),
      onCopy: vi.fn(),
      onOpenOriginal: vi.fn(),
      onShowHex: vi.fn(),
      head: null,
      onRetry,
    };

    const { rerender } = render(<ViewerBody {...baseProps} mode="source" />);
    const alert1 = screen.getByTestId("error-state");
    expect(alert1.textContent).toContain("미리보기 실패");
    fireEvent.click(screen.getByRole("button", { name: "다시 불러오기" }));
    expect(onRetry).toHaveBeenCalledTimes(1);

    rerender(<ViewerBody {...baseProps} mode="hex" metadataError="메타 실패" />);
    const alert2 = screen.getByTestId("error-state");
    expect(alert2.textContent).toContain("메타 실패");
    fireEvent.click(screen.getByRole("button", { name: "다시 불러오기" }));
    expect(onRetry).toHaveBeenCalledTimes(2);
  });

  it("InstalledProgramsPane shows loading text while pending and the failure with its retry on error", async () => {
    let resolveRows: (res: Response) => void = () => {};
    let fail = true;
    installFetch({
      "/installed-programs/rows": () => {
        if (fail) {
          return new Promise<Response>((resolve) => {
            resolveRows = resolve;
          });
        }
        return jsonResponse({
          run_id: "run-1",
          total: 1,
          rows: [
            {
              name: "7-Zip",
              publisher: "Igor Pavlov",
              category: "기타",
              status: "설치됨",
              install_time: "",
              uninstall_time: "",
              last_run: "",
              run_count: 1,
              risk_tags: [],
              linked_trace_count: 0,
              match_basis: "exact-path",
              is_system_component: false,
            },
          ],
        });
      },
      "/installed-programs": () =>
        jsonResponse({
          run_id: "run-1",
          total: 1,
          hidden_system_component_count: 0,
          status_counts: [],
          risk_tag_counts: [],
        }),
    });
    useAppStore.getState().navigate({ runId: "run-1", collection: "installed-programs" });
    renderWithClient(<InstalledProgramsPane />);

    expect(await screen.findByTestId("installed-programs-loading")).toBeTruthy();

    resolveRows(jsonResponse({ detail: "설치 목록 오류" }, 500));
    const alert = await screen.findByTestId("installed-programs-error");
    expect(alert.textContent).toContain("설치 목록 오류");

    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "다시 불러오기" }));
    await waitFor(() => expect(screen.queryByTestId("installed-programs-error")).toBeNull());
    expect(screen.getByText("7-Zip")).toBeTruthy();
  });

  it("UserActivityPane shows loading text while pending and the failure with its retry on error", async () => {
    let resolveRows: (res: Response) => void = () => {};
    let fail = true;
    installFetch({
      "/user-activity/rows": () => {
        if (fail) {
          return new Promise<Response>((resolve) => {
            resolveRows = resolve;
          });
        }
        return jsonResponse({
          run_id: "run-1",
          total: 1,
          rows: [
            {
              time: "2026-10-01T09:00:00Z",
              user: "analyst",
              user_sid: null,
              action: "logon",
              action_label: "로그온",
              target: "HOST-1",
              app: "Security",
              direct: true,
              basis: "target_user_name",
            },
          ],
        });
      },
      "/user-activity": () =>
        jsonResponse({
          run_id: "run-1",
          categories: [{ id: "logon", label: "로그온", count: 1, direct_count: 1, inferred_count: 0 }],
        }),
    });
    useAppStore.getState().navigate({ runId: "run-1", collection: "user-activity", kind: "logon" });
    renderWithClient(<UserActivityPane />);

    expect(await screen.findByTestId("user-activity-loading")).toBeTruthy();

    resolveRows(jsonResponse({ detail: "행위 목록 오류" }, 500));
    const alert = await screen.findByTestId("user-activity-error");
    expect(alert.textContent).toContain("행위 목록 오류");

    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "다시 불러오기" }));
    await waitFor(() => expect(screen.queryByTestId("user-activity-error")).toBeNull());
    expect(screen.getByText("HOST-1")).toBeTruthy();
  });
});
