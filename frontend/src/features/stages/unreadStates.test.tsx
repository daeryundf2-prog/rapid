/** WHY: evidence completeness: A list the server could not give is said, never read as "none" or "not run". */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useAppStore } from "../../state/store";
import { useAnalysisStore } from "../analysis/store";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { ValidationFacts } from "../viewer/views/meta/fileFacts";
import { ProcessPanel } from "./ProcessPanel";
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

it("처리 panel: an unread analysis list does not say 미실행", async () => {
  useAppStore.getState().navigate({ runId: RUN, collection: "process" });
  installFetch({ "/analyses": down });
  renderWithClient(<ProcessPanel />);
  const carve = await screen.findByTestId("process-analysis-carve");
  await waitFor(() => expect(carve.textContent).toContain("확인 못 함"));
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

it("뷰어 검증 상태: unread metadata is not 미계산", () => {
  render(<ValidationFacts preview={null} metadata={null} />);
  expect(screen.getByText("알 수 없음")).toBeTruthy();
});
