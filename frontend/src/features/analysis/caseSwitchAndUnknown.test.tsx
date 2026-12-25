/** WHY: evidence scope: Analysis screens: a dialog belongs to its case, an unread job list is unknown, nothing is dropped silently. */
import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetCommandRegistry } from "../../commands/registry";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { installFetch, jsonResponse, renderWithClient, resetGridStore } from "../grid/testSupport";
import { AnalysisDialog } from "./AnalysisDialog";
import { AnalysisFeature } from "./AnalysisFeature";
import { AnalysisPane } from "./AnalysisPane";
import { defaultForm, validateAnalysisForm } from "./analysisForm";
import { useAnalysisStore } from "./store";

function go(hash: string) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
}

beforeEach(() => {
  resetCommandRegistry();
  resetGridStore();
  useAnalysisStore.setState({ runId: null, analyses: [], available: true, dialog: null });
});
it("스냅샷 비교: a snapshot list that failed to load is said, not shown as an empty choice", async () => {
  const job = { analysis_id: "d1", kind: "vsc-discover", status: "completed", row_count: 1, options: {} };
  installFetch({
    "/rows": () => jsonResponse({ detail: "행을 읽지 못했습니다" }, 500),
    "/analyses": () => jsonResponse({ analyses: [job] }),
  });
  renderWithClient(<AnalysisDialog kind="vsc-compare" runId="run-1" onClose={() => {}} />);
  expect((await screen.findByTestId("snapshot-error")).textContent).toContain("행을 읽지 못했습니다");
});

afterEach(() => {
  cleanup();
  resetCommandRegistry();
  vi.unstubAllGlobals();
});

it("a run dialog with rows chosen in one case never carries over to another case", async () => {
  installFetch({ "/analyses": () => jsonResponse({ analyses: [] }) });
  go("#/case/run-1/explore/files");
  const view = renderWithClient(<AnalysisFeature runId="run-1" />);
  act(() =>
    useAnalysisStore.getState().openDialog({ kind: "ocr-batch", preset: { locators: ["/candidates/4"] } }),
  );
  await screen.findByTestId("analysis-target");
  view.rerender(<AnalysisFeature runId="run-2" />);
  await waitFor(() => expect(screen.queryByTestId("analysis-target")).toBeNull());
  expect(useAnalysisStore.getState().dialog).toBeNull();
});

it("a run started in one case does not move the next case's screen or close its dialog", async () => {
  let answer = () => {};
  const started = new Promise<Response>((resolve) => {
    answer = () => resolve(jsonResponse({ analysis_id: "a-1", status: "queued" }, 202));
  });
  installFetch({
    "/analyses": (_url, init) => (init?.method === "POST" ? started : jsonResponse({ analyses: [] })),
  });
  go("#/case/run-1/explore/files");
  const view = renderWithClient(<AnalysisFeature runId="run-1" />);
  act(() => useAnalysisStore.getState().openDialog({ kind: "ntfs-meta" }));
  const submit = await screen.findByTestId("analysis-submit");
  await waitFor(() => expect(submit.getAttribute("aria-disabled")).not.toBe("true"));
  fireEvent.click(submit);
  act(() => go("#/case/run-2/explore/files"));
  view.rerender(<AnalysisFeature runId="run-2" />);
  act(() => useAnalysisStore.getState().openDialog({ kind: "carve" }));
  await act(async () => {
    answer();
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
  expect(useAppStore.getState().route).toMatchObject({ runId: "run-2", collection: "files" });
  expect(useAnalysisStore.getState().dialog?.kind).toBe("carve");
});

it("does not say an analysis never ran while the job list is loading or could not be read", async () => {
  let fail!: () => void;
  const answer = new Promise<Response>((resolve) => {
    fail = () => resolve(jsonResponse({ detail: "디스크 오류" }, 500));
  });
  installFetch({ "/analyses": () => answer });
  go("#/case/run-1/explore/analysis/carve");
  renderWithClient(<AnalysisPane />);
  const pane = await screen.findByTestId("analysis-pane");
  expect(pane.textContent).not.toContain("아직 실행하지 않았습니다");
  expect(pane.textContent).toContain("불러오는 중");
  await act(async () => fail());
  await waitFor(() => expect(pane.textContent).toContain("디스크 오류"));
  expect(pane.textContent).not.toContain("아직 실행하지 않았습니다");
});

it("names the extension it cannot use instead of dropping it", () => {
  const errors = validateAnalysisForm("carve", { ...defaultForm("carve"), ext: ".bin, .한글, .tar.gz" });
  expect(errors.ext).toContain(".한글");
  expect(errors.ext).toContain(".tar.gz");
  expect(
    validateAnalysisForm("carve", { ...defaultForm("carve"), ext: ".bin, *.DAT; " }).ext,
  ).toBeUndefined();
});
