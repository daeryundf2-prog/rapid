import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse } from "../grid/testSupport";
import { ReviewPanel } from "./ReviewReportStage";

vi.mock("../grid/DataGrid", () => ({ DataGrid: () => <div data-testid="grid-stub" /> }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

it("the review panel shows an unreadable review list as an alert with a retry, not count-less links", async () => {
  const hash = "#/case/run-1/review/board";
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
  let reviewCalls = 0;
  installFetch({
    "/review-counts": () => {
      reviewCalls += 1;
      return reviewCalls === 1
        ? jsonResponse({ detail: "판정 목록을 읽지 못했습니다: file is not a database" }, 503)
        : jsonResponse({ run_id: "run-1", exists: true, by_status: { relevant: 3 }, report_candidates: 0 });
    },
    "/case": () => jsonResponse({ exists: false, case: null }),
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <ReviewPanel />
    </QueryClientProvider>,
  );
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("판정 목록을 읽지 못했습니다: file is not a database");
  fireEvent.click(within(alert).getByRole("button", { name: "다시 불러오기" }));
  const statuses = await screen.findByRole("list", { name: "판정" });
  await waitFor(() =>
    expect(within(statuses).getByRole("link", { name: /^관련 있음 ?\d+$/ }).textContent).toContain("3"),
  );
  expect(screen.queryByRole("alert")).toBeNull();
});
