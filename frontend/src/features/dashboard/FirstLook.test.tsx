import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { mockFetch, renderWithQuery } from "../case/testUtils";
import { FirstLook } from "./FirstLook";

beforeEach(() => {
  resetAppStore();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("pivots from the first evidence rule, not a processing warning, and counts only the scoped run", async () => {
  const { calls } = mockFetch({
    "GET /api/runs/r1/summary": {
      summary: { counts: { docs: 3, document_candidates: 7, indicators: 14, timeline_events: 5 } },
    },
    "GET /api/runs/r1/review-counts": { exists: true, by_status: { "needs-review": 1 } },
    "GET /api/runs/r1/briefing": {
      run_id: "r1",
      completed: true,
      lines: [
        { severity: "경고", text: "처리 오류 1건", route: { collection: "process" } },
        {
          severity: "주의",
          text: "synthetic-flag 2건",
          route: { collection: "artifacts", kind: "eventlog", flags: ["log.test"] },
        },
      ],
    },
    "GET /api/runs/r1/timeline-histogram": {
      total_events: 5,
      parsed_events: 2,
      unparsed_events: 3,
      bucket_seconds: 3600,
      buckets: [{ start: "2026-10-10T00:00:00Z", end: "2026-10-10T01:00:00Z", count: 2 }],
    },
  });
  renderWithQuery(<FirstLook runId="r1" compact />);
  const flag = await screen.findByTestId("first-flag");
  expect(flag.textContent).toContain("synthetic-flag");
  await waitFor(() => expect(screen.getByTestId("first-timeline").textContent).toContain("2건"));
  expect(screen.getByTestId("first-docs").textContent).toContain("3건");
  expect(screen.getByTestId("first-review").textContent).toContain("1건");
  expect(calls.every((c) => c.method === "GET")).toBe(true);
  fireEvent.click(flag);
  expect(useAppStore.getState().route).toMatchObject({
    runId: "r1",
    collection: "artifacts",
    kind: "eventlog",
    flags: ["log.test"],
    report: true,
  });
});
it("does not present an unqueried count as zero or a stale rule as a case finding", async () => {
  mockFetch({
    "GET /api/runs/r2/summary": { summary: { counts: { docs: 0 } } },
    "GET /api/runs/r2/briefing": {
      run_id: "r1",
      completed: true,
      lines: [{ text: "stale", route: { collection: "files", flags: ["r"] } }],
    },
  });
  renderWithQuery(<FirstLook runId="r2" compact />);
  await waitFor(() => expect(screen.getByTestId("first-docs").textContent).toContain("0건"));
  expect(screen.getByTestId("first-review").textContent).toContain("—");
  expect(screen.getByTestId("first-review").textContent).not.toContain("미확인");
  expect(screen.queryByTestId("first-flag")).toBeNull();
  fireEvent.click(screen.getByTestId("first-docs"));
  expect(useAppStore.getState().route).toMatchObject({
    runId: "r2",
    collection: "docs",
    category: "matched",
    report: true,
  });
});
it("an unreadable review list is an alert with the server's reason and a retry, not a count", async () => {
  let reviewCalls = 0;
  mockFetch({
    "GET /api/runs/r3/summary": { summary: { counts: { docs: 0 } } },
    "GET /api/runs/r3/review-counts": () => {
      reviewCalls += 1;
      return reviewCalls === 1
        ? new Response(JSON.stringify({ detail: "판정 목록을 읽지 못했습니다: file is not a database" }), {
            status: 503,
            headers: { "content-type": "application/json" },
          })
        : { exists: true, by_status: { "needs-review": 2 } };
    },
  });
  renderWithQuery(<FirstLook runId="r3" compact />);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("판정 목록을 읽지 못했습니다: file is not a database");
  expect(screen.getByTestId("first-review").textContent).not.toMatch(/\d건/);
  fireEvent.click(within(alert).getByRole("button", { name: "다시 불러오기" }));
  await waitFor(() => expect(screen.getByTestId("first-review").textContent).toContain("2건"));
  expect(screen.queryByRole("alert")).toBeNull();
});
