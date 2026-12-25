/** WHY: evidence completeness: A list the server could not give is said, never read as "none" or "not run". */
import { cleanup, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useAppStore } from "../../state/store";
import { useAnalysisStore } from "../analysis/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { AnalysisTable } from "./AnalysisTable";
import { ReviewPanel } from "./ReviewPanel";
import { StepList } from "./StepList";

const RUN = "run-1";
const down = () => jsonResponse({ detail: "서버 오류" }, 500);

beforeEach(() => {
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("처리 단계: an unread analysis list does not say 미실행", async () => {
  useAppStore.getState().navigate({ runId: RUN, collection: "process" });
  installFetch({ "/analyses": down });
  renderWithClient(<AnalysisTable runId={RUN} selectedId={undefined} />);
  const carve = await screen.findByTestId("analysis-card-carve");
  await waitFor(() => expect(carve.textContent).toContain("알 수 없음"));
  expect(carve.textContent).not.toContain("미실행");
});

it("처리 단계: a failed summary is not a run without steps", async () => {
  installFetch({ "/summary": down });
  renderWithClient(<StepList runId={RUN} />);
  expect(await screen.findByText(/단계 목록을 불러오지 못했습니다: 서버 오류/)).toBeTruthy();
  expect(screen.queryByText("기록된 처리 단계가 없습니다.")).toBeNull();
});

it("검토 panel: a failed tree does not ask to run the 특이사항 analysis again", async () => {
  useAppStore.getState().navigate({ runId: RUN, collection: "review" });
  installFetch({ "/tree": down });
  renderWithClient(<ReviewPanel />);
  const note = await screen.findByTestId("review-flags-missing");
  await waitFor(() => expect(note.textContent).toContain("불러오지 못했습니다: 서버 오류"));
});
