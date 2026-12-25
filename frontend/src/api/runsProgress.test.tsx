import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { installFetch, jsonResponse, queryWrapper } from "../features/grid/testSupport";
import { useAppStore } from "../state/store";
import { RUNS_QUERY_KEY, useRunsPoll } from "./runsProgress";

let serverUp = true;

beforeEach(() => {
  serverUp = true;
  useAppStore.setState({ runs: [], runsStatus: "loading", runsUnauthorized: false });
  installFetch({
    "/api/runs": () =>
      serverUp
        ? jsonResponse({ runs: [{ run_id: "run-1", status: "completed" }] })
        : jsonResponse({ detail: "down" }, 503),
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("useRunsPoll status", () => {
  it("recovers to ok when the poll after an outage returns the same runs as before", async () => {
    const { client, wrapper } = queryWrapper();
    renderHook(() => useRunsPoll(), { wrapper });
    await waitFor(() => expect(useAppStore.getState().runsStatus).toBe("ok"));

    serverUp = false;
    await act(async () => {
      await client.refetchQueries({ queryKey: RUNS_QUERY_KEY });
    });
    await waitFor(() => expect(useAppStore.getState().runsStatus).toBe("error"));

    serverUp = true;
    await act(async () => {
      await client.refetchQueries({ queryKey: RUNS_QUERY_KEY });
    });
    await waitFor(() => expect(useAppStore.getState().runsStatus).toBe("ok"));
  });
});
