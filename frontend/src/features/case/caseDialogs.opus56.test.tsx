import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CaseDetail, CaseEvidence } from "../../api/cases";
import type { RunPlanPreview } from "../../api/runPlan";
import { useToastStore } from "../../components/toastStore";
import { resetAppStore } from "../../state/store";
import { CaseEditDialog } from "./CaseDialogs";
import { CaseFeature } from "./CaseFeature";
import { CasePicker } from "./CasePicker";
import { CaseWizard } from "./CaseWizard";
import { useCaseLinks } from "./caseLink";
import { useCaseDialogs } from "./dialogs";
import { EvidenceHashButton, SealDetails } from "./IntegritySeal";
import { caseQueryKey, sealState } from "./integrity";
import { Modal } from "./Modal";
import { RunDialog } from "./RunDialog";
import { SearchOptionsButton } from "./SearchOptionsPopover";
import { useSearchState } from "./searchState";
import { mockFetch, renderWithQuery } from "./testUtils";

configure({ asyncUtilTimeout: 5000 });

const fail = (detail: string, status = 500) =>
  new Response(JSON.stringify({ detail }), { status, headers: { "content-type": "application/json" } });
const json = (body: unknown) =>
  new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

const group = (id: string, label: string, skippable = true) => ({
  id,
  label,
  default_on: true,
  skippable,
  tasks: [{ id, label }],
});
const preview = (mode: string): RunPlanPreview => ({
  mode,
  groups: [group("prepare", "준비", false), group("docs", "문서"), group("email", "메일")],
});
const previewRoute = (call: { url: string }) =>
  preview(new URL(call.url, "http://x").searchParams.get("mode") ?? "fraud");
const checkbox = (name: string) =>
  screen.getByRole("checkbox", { name: new RegExp(`^${name}`) }) as HTMLInputElement;

beforeEach(() => {
  window.location.hash = "";
  resetAppStore();
  useCaseLinks.setState({ byRun: {}, loading: {} });
  useCaseDialogs.setState({ open: null, deleteRunId: null, target: {}, notice: "" });
  useToastStore.getState().clear();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("CaseWizard", () => {
  async function toStep(target: 2 | 3) {
    fireEvent.change(screen.getByLabelText("사건 번호", { exact: false }), { target: { value: "2026-1" } });
    fireEvent.click(screen.getByTestId("wizard-next"));
    await screen.findByTestId("wizard-step-evidence");
    fireEvent.change(screen.getByLabelText("증거 경로", { exact: false }), {
      target: { value: "/ev/a.E01" },
    });
    if (target === 3) {
      fireEvent.click(screen.getByTestId("wizard-next"));
      await screen.findByTestId("wizard-step-options");
    }
  }

  it("keeps the processing groups the examiner unchecked after 이전 and 다음", async () => {
    mockFetch({
      "GET /api/run-plan/preview": previewRoute,
      "POST /api/cases/evidence-check": { ok: true, runnable: true },
    });
    renderWithQuery(<CaseWizard runIsActive={false} onClose={() => {}} />);
    await toStep(3);
    await waitFor(() => expect(checkbox("문서").checked).toBe(true));
    fireEvent.click(checkbox("문서"));
    await waitFor(() => expect(checkbox("문서").checked).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: "이전" }));
    await screen.findByTestId("wizard-step-evidence");
    fireEvent.click(screen.getByTestId("wizard-next"));
    await screen.findByTestId("wizard-step-options");
    await waitFor(() => expect(checkbox("준비").checked).toBe(true));
    await act(async () => {});
    expect(checkbox("문서").checked).toBe(false);
    expect(screen.getByTestId("wizard-summary").textContent).toContain("docs");
  });

  it("a mode change still re-applies the defaults", async () => {
    mockFetch({
      "GET /api/run-plan/preview": previewRoute,
      "POST /api/cases/evidence-check": { ok: true, runnable: true },
    });
    renderWithQuery(<CaseWizard runIsActive={false} onClose={() => {}} />);
    await toStep(3);
    await waitFor(() => expect(checkbox("문서").checked).toBe(true));
    fireEvent.click(checkbox("문서"));
    fireEvent.change(screen.getByLabelText("모드"), { target: { value: "hacking" } });
    await waitFor(() => expect(checkbox("문서").checked).toBe(true));
  });

  it("이전 during the path check is not overridden when the check answers", async () => {
    const reply = deferred<Response>();
    mockFetch({
      "GET /api/run-plan/preview": previewRoute,
      "POST /api/cases/evidence-check": () => reply.promise,
    });
    renderWithQuery(<CaseWizard runIsActive={false} onClose={() => {}} />);
    await toStep(2);
    fireEvent.click(screen.getByTestId("wizard-next"));
    await screen.findByText("증거 경로를 확인하는 중…");
    fireEvent.click(screen.getByRole("button", { name: "이전" }));
    await act(async () => {
      reply.resolve(json({ ok: true, runnable: true }));
    });
    await act(async () => {
      await new Promise((done) => setTimeout(done, 20));
    });
    expect(screen.queryByTestId("wizard-step-options")).toBeNull();
    expect(screen.getByTestId("wizard-step-info")).toBeTruthy();
  });
});

describe("RunDialog", () => {
  it("starts one run however often 실행 is pressed while the request is in flight", async () => {
    const reply = deferred<Response>();
    const { calls } = mockFetch({
      "GET /api/run-plan/preview": previewRoute,
      "POST /api/runs": () => reply.promise,
      "POST /api/runs/sample": () => reply.promise,
    });
    renderWithQuery(<RunDialog runIsActive={false} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText("증거 경로 (E01 / 폴더)"), { target: { value: "/ev/a" } });
    const submit = screen.getByRole("button", { name: "실행" });
    fireEvent.click(submit);
    await waitFor(() => expect(calls.filter((c) => c.url === "/api/runs")).toHaveLength(1));
    await act(async () => {
      await new Promise((done) => setTimeout(done, 10));
    });
    fireEvent.click(submit);
    fireEvent.click(screen.getByRole("button", { name: "샘플 실행" }));
    await act(async () => {
      await new Promise((done) => setTimeout(done, 20));
    });
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
  });

  it("sends no skip list of the previous mode when the new mode's groups cannot be read", async () => {
    const { calls } = mockFetch({
      "GET /api/run-plan/preview": (call: { url: string }) =>
        call.url.includes("mode=hacking") ? fail("미리보기 오류") : previewRoute(call),
      "POST /api/runs": { run_id: "r9", status: "queued" },
    });
    renderWithQuery(<RunDialog runIsActive={false} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText("증거 경로 (E01 / 폴더)"), { target: { value: "/ev/a" } });
    await waitFor(() => expect(checkbox("문서").checked).toBe(true));
    fireEvent.click(checkbox("문서"));
    fireEvent.change(screen.getByLabelText("모드"), { target: { value: "hacking" } });
    expect((await screen.findByTestId("run-plan-groups-error")).textContent).toContain("모드 기본값");
    fireEvent.click(screen.getByRole("button", { name: "실행" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/runs")).toBe(true));
    expect(calls.find((c) => c.url === "/api/runs")?.body).not.toHaveProperty("skip_groups");
  });
});

describe("검색 옵션 확장자", () => {
  it("accepts a second extension typed after a comma", () => {
    mockFetch({ "GET /api/keyword-packs": { packs: [] } });
    useSearchState.setState({ runId: "r1", popoverOpen: true });
    useSearchState.getState().resetOptions();
    renderWithQuery(<SearchOptionsButton runId="r1" />);
    const input = screen.getByLabelText("확장자 (쉼표로 구분)") as HTMLInputElement;
    for (const key of "pdf,docx") fireEvent.change(input, { target: { value: input.value + key } });
    expect(input.value).toBe("pdf,docx");
    expect(useSearchState.getState().options.extensions).toEqual(["pdf", "docx"]);
    fireEvent.click(screen.getByRole("button", { name: "기본값" }));
    expect(input.value).toBe("");
  });
});

const evidence = (over: Partial<CaseEvidence>): CaseEvidence =>
  ({
    citation_id: "E1",
    case_id: "case-1",
    evidence_number: "E-01",
    display_name: "a.dd",
    source_type: "raw",
    path: "/ev/a.dd",
    size_bytes: 10,
    hash_verify: true,
    hash_expected: "",
    hash_status: "computed",
    hash_status_label: "계산됨",
    hash_message: "",
    hashes: {},
    added_at: null,
    runs: [],
    ...over,
  }) as CaseEvidence;

const detail = (over: Partial<CaseDetail> = {}): CaseDetail =>
  ({
    case_id: "case-1",
    case_number: "2026-1",
    name: "사건",
    case_type: "",
    examiner: "김검사",
    requester: "",
    organization: "",
    description: "",
    case_root: "",
    citation_prefix: "C",
    status: "open",
    created_at: null,
    updated_at: null,
    evidence_count: 1,
    run_count: 1,
    note_count: 0,
    evidence: [],
    ...over,
  }) as CaseDetail;

it("사건 정보 편집 sends only the edited field after someone else changed another one", async () => {
  const { calls } = mockFetch({
    "GET /api/cases/case-1": { case: detail() },
    "PATCH /api/cases/case-1": { case: detail() },
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <CaseEditDialog caseId="case-1" onClose={() => {}} />
    </QueryClientProvider>,
  );
  fireEvent.change(await screen.findByLabelText("사건명"), { target: { value: "새 사건명" } });
  act(() => {
    client.setQueryData(caseQueryKey("case-1"), detail({ examiner: "이검사" }));
  });
  await waitFor(() => expect((screen.getByLabelText("검사관") as HTMLInputElement).value).toBe("이검사"));
  fireEvent.click(screen.getByRole("button", { name: "저장" }));
  await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
  expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ name: "새 사건명" });
});

describe("케이스 전환", () => {
  const cases = {
    cases: [detail({ evidence: [evidence({ runs: [{ run_id: "r1", exists: true } as never] })] })],
  };
  const runs = { runs: [{ run_id: "r1", status: "completed", request: { root: "/ev/a" } }] };

  it("a failed runs list does not call every run removed", async () => {
    mockFetch({ "GET /api/cases": cases, "GET /api/runs": () => fail("x") });
    renderWithQuery(<CasePicker currentRunId={null} onClose={() => {}} />);
    await screen.findByText("처리 작업 목록을 불러오지 못했습니다.");
    await screen.findByText(/증거 E-01/);
    expect(screen.queryByText(/목록에서 제거된 처리 작업/)).toBeNull();
    expect(screen.getByText(/r1/)).toBeTruthy();
  });

  it("a failed case list does not file every run under 케이스 없는 처리 작업", async () => {
    mockFetch({ "GET /api/cases": () => fail("x"), "GET /api/runs": runs });
    renderWithQuery(<CasePicker currentRunId={null} onClose={() => {}} />);
    await screen.findByText("케이스 목록을 불러오지 못했습니다.");
    expect(await screen.findByRole("button", { name: /완료/ })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "케이스 없는 처리 작업" })).toBeNull();
  });
});

describe("증거 해시 다시 계산", () => {
  it("re-reads the case when only some of the requests were accepted, and shows the refusal", async () => {
    const items = [
      evidence({ citation_id: "E1", evidence_number: "E-01" }),
      evidence({ citation_id: "E2", evidence_number: "E-02" }),
    ];
    mockFetch({
      "POST /api/cases/case-1/evidence/E1/hash": { evidence: items[0] },
      "POST /api/cases/case-1/evidence/E2/hash": () => fail("이미 계산 중입니다", 409),
    });
    const client = new QueryClient();
    const invalidate = vi.spyOn(client, "invalidateQueries");
    render(
      <QueryClientProvider client={client}>
        <SealDetails caseId="case-1" seal={sealState(items)} />
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "다시 검증 (증거 2건)" }));
    await waitFor(() =>
      expect(useToastStore.getState().toasts.at(-1)?.text).toBe(
        "해시 계산 실패: 증거 E-02: 이미 계산 중입니다",
      ),
    );
    expect(invalidate).toHaveBeenCalledWith({ queryKey: caseQueryKey("case-1") });
  });

  it("shows a single refused request too", async () => {
    mockFetch({ "POST /api/cases/case-1/evidence/E1/hash": () => fail("증거 파일이 없습니다", 409) });
    renderWithQuery(<EvidenceHashButton caseId="case-1" item={evidence({})} />);
    fireEvent.click(screen.getByRole("button", { name: /해시 다시 계산/ }));
    await waitFor(() =>
      expect(useToastStore.getState().toasts.at(-1)).toMatchObject({
        text: "해시 계산 실패: 증거 E-01: 증거 파일이 없습니다",
        tone: "error",
      }),
    );
  });
});

it("Esc that ends a Hangul composition does not close the dialog", () => {
  const onClose = vi.fn();
  render(
    <Modal title="제목" onClose={onClose}>
      <input aria-label="이름" />
    </Modal>,
  );
  const input = screen.getByLabelText("이름");
  fireEvent.keyDown(input, { key: "Escape", isComposing: true, keyCode: 229 });
  expect(onClose).not.toHaveBeenCalled();
  fireEvent.keyDown(input, { key: "Escape" });
  expect(onClose).toHaveBeenCalledTimes(1);
});

describe("CaseFeature dialogs", () => {
  it("보고서 내보내기 does not carry one case's 사건 번호 into another run's report", async () => {
    mockFetch({});
    const link = (caseNumber: string) => ({
      caseId: caseNumber,
      caseNumber,
      evidenceCitationId: "",
      evidenceNumber: "",
      examiner: `${caseNumber} 검사관`,
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const ui = (runId: string) => (
      <QueryClientProvider client={client}>
        <CaseFeature runId={runId} />
      </QueryClientProvider>
    );
    const view = render(ui("r1"));
    await waitFor(() => expect(useCaseLinks.getState().byRun.r1).toBeNull());
    act(() => {
      useCaseLinks.setState({ byRun: { r1: link("2026-A"), r2: link("2026-B") } });
      useCaseDialogs.getState().openDialog("report");
    });
    const dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText("사건 번호 (선택)") as HTMLInputElement).value).toBe("2026-A");
    view.rerender(ui("r2"));
    const field = () => screen.queryByLabelText("사건 번호 (선택)") as HTMLInputElement | null;
    expect(field()?.value ?? "").not.toBe("2026-A");
  });

  it("a save that answers after its dialog was closed leaves the next dialog open", async () => {
    const reply = deferred<Response>();
    mockFetch({
      "GET /api/cases/case-1": { case: detail() },
      "PATCH /api/cases/case-1": () => reply.promise,
      "GET /api/doctor": { status: "ok", summary: { ok: 1, warn: 0, error: 0 }, checks: [] },
    });
    renderWithQuery(<CaseFeature runId={null} />);
    act(() => useCaseDialogs.getState().openDialog("case-edit", { caseId: "case-1" }));
    fireEvent.change(await screen.findByLabelText("사건명"), { target: { value: "새 사건명" } });
    fireEvent.click(screen.getByRole("button", { name: "저장" }));
    fireEvent.click(screen.getByRole("button", { name: "취소" }));
    act(() => useCaseDialogs.getState().openDialog("doctor"));
    await screen.findByRole("dialog", { name: "환경 점검" });
    await act(async () => {
      reply.resolve(json({ case: detail({ name: "새 사건명" }) }));
    });
    await waitFor(() => expect(useCaseDialogs.getState().notice).toContain("저장했습니다"));
    expect(useCaseDialogs.getState().open).toBe("doctor");
  });
});
