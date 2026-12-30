import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { getAnnouncerSnapshot } from "../../a11y/announcer";
import { snapshotSummary } from "../dashboard/caseCards";
import { RunKeywordsField } from "./RunKeywordsField";
import { buildRunBody, DEFAULT_RUN_FORM, type RunForm, validateRunForm } from "./runForm";
import { summarizeRunRequest } from "./runSummary";
import { mockFetch, type RecordedCall, renderWithQuery } from "./testUtils";

const USUAL: Record<string, string[]> = { fraud: ["invoice", "bank"], hacking: ["malware"] };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

let form: RunForm;
function Form() {
  const [state, setState] = useState<RunForm>({ ...DEFAULT_RUN_FORM, root: "D:/e" });
  form = state;
  return (
    <>
      <button type="button" onClick={() => setState({ ...state, mode: "hacking" })}>
        침해
      </button>
      <button type="button" onClick={() => setState({ ...state, mode: "fraud" })}>
        부정
      </button>
      <RunKeywordsField
        key={state.mode}
        form={state}
        onChange={(key, value) => setState((now) => ({ ...now, [key]: value }))}
      />
    </>
  );
}

function open() {
  mockFetch({
    "GET /api/run-plan/preview": (call: RecordedCall) => {
      const mode = new URL(call.url, "http://x").searchParams.get("mode") ?? "";
      return { mode, groups: [], keywords: USUAL[mode] };
    },
  });
  renderWithQuery(<Form />);
  return screen.findByRole("group", { name: "문서에서 찾을 키워드 (2개)" });
}
const shown = () => screen.queryAllByRole("listitem").map((item) => item.textContent?.replace("×", ""));
const add = (words: string) => {
  const input = screen.getByRole("textbox", { name: "더할 키워드" });
  fireEvent.change(input, { target: { value: words } });
  fireEvent.keyDown(input, { key: "Enter" });
};

it("shows the words of the mode, and sends none while they are unchanged", async () => {
  await open();
  expect(shown()).toEqual(["invoice", "bank"]);
  expect(buildRunBody(form)).not.toHaveProperty("keywords");
});

it("words are added and taken out, and each mode keeps its own", async () => {
  await open();
  add("비자금, INVOICE,  이면  계약 ,");
  expect(shown()).toEqual(["invoice", "bank", "비자금", "이면 계약"]);
  fireEvent.click(screen.getByRole("button", { name: "키워드 bank 빼기" }));
  expect(buildRunBody(form).keywords).toEqual(["invoice", "비자금", "이면 계약"]);

  fireEvent.click(screen.getByRole("button", { name: "침해" }));
  await screen.findByRole("group", { name: "문서에서 찾을 키워드 (1개)" });
  expect(shown()).toEqual(["malware"]);
  expect(buildRunBody(form)).not.toHaveProperty("keywords");

  fireEvent.click(screen.getByRole("button", { name: "부정" }));
  expect(buildRunBody(form).keywords).toEqual(["invoice", "비자금", "이면 계약"]);
  fireEvent.click(screen.getByRole("button", { name: "기본 키워드로" }));
  expect(shown()).toEqual(["invoice", "bank"]);
  expect(buildRunBody(form)).not.toHaveProperty("keywords");
});

it("all words can be taken out, and that is said", async () => {
  const field = await open();
  for (const word of ["invoice", "bank"])
    fireEvent.click(screen.getByRole("button", { name: `키워드 ${word} 빼기` }));
  expect(field.textContent).toContain("키워드가 없어 문서 본문에서 찾는 말이 없습니다.");
  expect(buildRunBody(form).keywords).toEqual([]);
});

it("a word that is too long is refused and stays in the field", async () => {
  await open();
  const input = screen.getByRole("textbox", { name: "더할 키워드" });
  const reason = () => document.getElementById(input.getAttribute("aria-describedby")?.split(" ")[0] ?? "");
  expect(input.getAttribute("aria-invalid")).toBe("false");
  add("가".repeat(101));
  expect(input.getAttribute("aria-invalid")).toBe("true");
  const said = reason();
  expect(said?.textContent).toContain("100자까지");
  await waitFor(() => expect(getAnnouncerSnapshot().assertive).toContain("100자까지"));
  // WHY: evidence: the line speaks when it appears, so the same line must stay while the word grows, or every letter would be read out.
  fireEvent.change(input, { target: { value: "가".repeat(102) } });
  expect(reason()).toBe(said);
  expect(shown()).toHaveLength(2);
  expect(validateRunForm(form).keywords).toContain("100자까지");
  fireEvent.click(screen.getByRole("button", { name: "침해" }));
  await screen.findByRole("group", { name: "문서에서 찾을 키워드 (1개)" });
  expect(validateRunForm(form)).toEqual({});
  expect(screen.getByRole("textbox", { name: "더할 키워드" }).getAttribute("aria-invalid")).toBe("false");
});

it("Enter adds the word and does not start the run, nor while a Hangul syllable is composed", async () => {
  const started = vi.fn();
  mockFetch({ "GET /api/run-plan/preview": { mode: "fraud", groups: [], keywords: USUAL.fraud } });
  const { container } = renderWithQuery(
    // biome-ignore lint/a11y/noStaticElementInteractions: the wizard starts the run on Enter in a field
    <div onKeyDown={started}>
      <Form />
    </div>,
  );
  await screen.findByRole("group", { name: /키워드/ });
  const input = screen.getByRole("textbox", { name: "더할 키워드" });
  fireEvent.change(input, { target: { value: "비자금" } });
  fireEvent.keyDown(input, { key: "Enter", isComposing: true });
  expect(shown()).toHaveLength(2);
  started.mockClear();
  fireEvent.keyDown(input, { key: "Enter" });
  expect(shown()).toHaveLength(3);
  expect(started).not.toHaveBeenCalled();
  expect(container).toBeTruthy();
});

it("the record of a run names the words it looked for", () => {
  const snapshot = {
    captured_at: "2026-01-01T00:00:00Z",
    snapshot: { request: { mode: "fraud", keywords: ["비자금"] }, profile: { keywords: ["비자금"] } },
  } as unknown as Parameters<typeof snapshotSummary>[0];
  expect(snapshotSummary(snapshot, "UTC")).toContain("고른 키워드 1개");
  expect(summarizeRunRequest({ keywords: ["비자금", "이면 계약"] })).toEqual([
    { key: "keywords", label: "문서에서 찾을 키워드", value: "비자금, 이면 계약" },
  ]);
});

it("a word that is typed but not added is looked for too, and leaves with its field", async () => {
  await open();
  const input = screen.getByRole("textbox", { name: "더할 키워드" });
  fireEvent.change(input, { target: { value: "비자금" } });
  expect(shown()).toEqual(["invoice", "bank"]);
  expect(buildRunBody(form).keywords).toEqual(["invoice", "bank", "비자금"]);
  fireEvent.click(screen.getByRole("button", { name: "키워드 bank 빼기" }));
  expect(buildRunBody(form).keywords).toEqual(["invoice", "비자금"]);
  fireEvent.click(screen.getByRole("button", { name: "침해" }));
  await screen.findByRole("group", { name: "문서에서 찾을 키워드 (1개)" });
  expect(buildRunBody(form)).not.toHaveProperty("keywords");
});

it("own words stay in sight when those of the mode cannot be read", async () => {
  mockFetch({ "GET /api/run-plan/preview": () => new Response("{}", { status: 503 }) });
  const own = { ...DEFAULT_RUN_FORM, keywords: { fraud: ["비자금"] } };
  renderWithQuery(<RunKeywordsField form={own} onChange={() => undefined} />);
  expect(shown()).toEqual(["비자금"]);
  cleanup();
  renderWithQuery(<RunKeywordsField form={DEFAULT_RUN_FORM} onChange={() => undefined} />);
  expect(await screen.findByTestId("run-keywords-error")).toBeTruthy();
});
