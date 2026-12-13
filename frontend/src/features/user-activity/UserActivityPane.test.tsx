import { cleanup, screen, waitFor } from "@testing-library/react";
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
});
