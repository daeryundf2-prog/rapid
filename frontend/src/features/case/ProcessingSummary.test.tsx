import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { ProcessingSummary } from "./ProcessingSummary";
import { mockFetch, renderWithQuery } from "./testUtils";

beforeEach(() => {
  resetAppStore();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("shows processing counts and only the file types present, never a rule or search-term hit", async () => {
  const { calls } = mockFetch({
    "GET /api/runs/r1/summary": {
      generated_at: "2026-10-10T01:02:00Z",
      root: "C:/out/_e01/fs",
      scan_scope_root: "C:/out/_e01/fs/Users",
      source: { recovered_root_manifest: { native_extraction_stats: { files: 98765, deleted_files: 321 } } },
      summary: {
        scanned_file_count: 1234,
        file_candidate_count: 16,
        file_category_counts: { documents: 12, images: 3, videos: 0, emails: 1 },
        counts: { artifacts: 5678, timeline_events: 90, validation_issues: 2, docs: 7, indicators: 4 },
      },
    },
  });
  renderWithQuery(<ProcessingSummary runId="r1" name="Synthetic" />);
  await waitFor(() => expect(screen.getByTestId("summary-processed").textContent).toContain("1,234개"));
  expect(screen.getByTestId("summary-processed").textContent).toContain("Users 폴더만");
  expect(screen.getByTestId("summary-collected").textContent).toContain("98,765개");
  expect(screen.getByTestId("summary-collected").textContent).toContain("지운 파일 321개 포함");
  expect(screen.getByTestId("summary-reviewable").textContent).toContain("16개");
  expect(screen.getByTestId("summary-reviewable").textContent).toContain("문서 12 · 이미지 3 · 이메일 1");
  expect(screen.getByTestId("summary-reviewable").textContent).not.toContain("동영상");
  expect(screen.getByTestId("summary-records").textContent).toContain("5,678건");
  expect(screen.getByTestId("summary-timeline").textContent).toContain("90건");
  expect(screen.getByTestId("processing-summary").textContent).not.toContain("적중 7");
  expect(calls.map((call) => call.url)).toEqual([expect.stringContaining("/api/runs/r1/summary")]);
  fireEvent.click(screen.getByTestId("summary-records"));
  expect(useAppStore.getState().route).toMatchObject({ runId: "r1", collection: "artifacts" });
});

it.each([
  [{ partition_start_sector: 2048 }, "처리한 파티션 전체"],
  [{ type: "folder" }, "입력한 증거 전체"],
])("names the scope of a run without a narrower one: %o", async (source, scope) => {
  mockFetch({
    "GET /api/runs/r3/summary": {
      generated_at: "2026-12-27T17:39:00Z",
      root: "C:/out/_e01/fs",
      scan_scope_root: "C:/out/_e01/fs",
      source,
      summary: {
        scanned_file_count: 10,
        file_candidate_count: 2,
        counts: { artifacts: 5, validation_issues: 0 },
      },
    },
  });
  renderWithQuery(<ProcessingSummary runId="r3" name="Synthetic" later="다시 처리하다 멈춤" />);
  await waitFor(() => expect(screen.getByTestId("summary-processed").textContent).toContain(scope));
  expect(screen.getByTestId("processing-summary").textContent).toContain(
    "다시 처리하다 멈춤 · 마지막으로 끝난 처리 2026-",
  );
  expect(screen.getByTestId("processing-summary").textContent).not.toContain("처리 완료");
});

it("says the summary could not be read instead of showing zeros", async () => {
  mockFetch({ "GET /api/runs/r2/summary": new Response("boom", { status: 500 }) });
  renderWithQuery(<ProcessingSummary runId="r2" name="Synthetic" />);
  await waitFor(() =>
    expect(screen.getByTestId("processing-summary").textContent).toContain("처리 현황을 불러오지 못했습니다"),
  );
  expect(screen.getByTestId("summary-records").textContent).toContain("—");
  expect(screen.queryByTestId("summary-collected")).toBeNull();
  expect(screen.getByTestId("summary-records").textContent).not.toContain("0건");
});
