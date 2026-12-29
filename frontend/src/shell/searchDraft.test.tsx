import { act, cleanup, fireEvent, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fetchSearchRows } from "../api/collections";
import { DEFAULT_SEARCH_OPTIONS } from "../api/keywordPacks";
import { connectGridToShell, gridRouteFromShell } from "../app/gridBridge";
import { formatSearchQuery, parseSearchQuery, useSearchState } from "../features/case/searchState";
import { mockFetch, renderWithQuery } from "../features/case/testUtils";
import { useHighlightTerms } from "../features/viewer/adapter";
import { resetAppStore, useAppStore } from "../state/store";
import { TopBar } from "./TopBar";

// D30-5 / D30-6: a question chosen in the search options is what the field shows, what the
// request sends and what is saved — and only for the case it was chosen in.
const pack = {
  id: "case-a-question",
  question: "Synthetic A?",
  category: "demo",
  keyword_packs: [],
  keywords: [],
  expanded_keywords: ["blue phrase"],
  collections: ["files"],
  artifact_kinds: [],
  event_ids: [],
  extensions: [".zip"],
  references: [],
  note: "",
  source_ref: "builtin",
};

function open(runId: string, q?: string) {
  act(() => useAppStore.getState().navigate({ runId, collection: q ? "search" : "files", q }));
}

function mount() {
  const { calls } = mockFetch({
    "GET /api/keyword-packs": { packs: [] },
    "GET /api/question-packs": { categories: ["demo"], packs: [pack] },
    "GET /api/runs/a/search": { matches: [] },
    "POST /api/runs/b/case-db/ensure": { database: "demo-b.db", case_id: "case-b" },
    "POST /api/case-db/saved-searches": { name: "B search" },
  });
  renderWithQuery(<TopBar />);
  return calls;
}

async function chooseQuestion() {
  fireEvent.click(screen.getByRole("button", { name: "검색 옵션" }));
  await screen.findByRole("option", { name: "Synthetic A?" });
  fireEvent.change(screen.getByLabelText("질문으로 시작"), { target: { value: pack.id } });
}

let off: () => void;

beforeEach(() => {
  resetAppStore({ route: { runId: null, collection: null } });
  off = connectGridToShell();
});

afterEach(() => {
  off();
  cleanup();
  vi.unstubAllGlobals();
  useSearchState.setState({ runId: null, keywords: [], options: DEFAULT_SEARCH_OPTIONS, popoverOpen: false });
});

it("keeps a quoted phrase one term and round-trips the field text", () => {
  expect(parseSearchQuery('"blue phrase" older, x')).toEqual(["blue phrase", "older", "x"]);
  expect(formatSearchQuery(["blue phrase", "older"])).toBe('"blue phrase" older');
  expect(parseSearchQuery(formatSearchQuery(["a,b", "c"]))).toEqual(["a,b", "c"]);
});

it("keeps the same regex terms in the submitted draft, grid request and viewer highlight", async () => {
  open("a");
  const calls = mount();
  act(() => useSearchState.getState().patchOptions({ mode: "regex" }));
  const input = screen.getByRole("searchbox") as HTMLInputElement;
  const query = 'a{2,4} "blue phrase"';
  const terms = ["a{2,4}", "blue phrase"];
  fireEvent.change(input, { target: { value: query } });
  fireEvent.submit(input.form as HTMLFormElement);
  expect(useSearchState.getState().keywords).toEqual(terms);
  const { result, rerender } = renderHook(() => useHighlightTerms());
  expect(result.current).toEqual(terms);
  const before = result.current;
  rerender();
  // WHY: the text views count every hit in up to 2 MB of evidence text again when this array changes.
  expect(result.current).toBe(before);
  await fetchSearchRows("a", { search: gridRouteFromShell().search }, 100);
  const request = calls.find((call) => call.url.startsWith("/api/runs/a/search"));
  expect(new URLSearchParams(request?.url.split("?")[1]).getAll("keyword")).toEqual(terms);
  act(() => useSearchState.getState().patchOptions({ mode: "exact" }));
  expect(input.value).toBe(query);
  expect(useSearchState.getState().keywords).toEqual(["a{2", "4}", "blue phrase"]);
  expect(gridRouteFromShell().search?.keywords).toEqual(result.current);
  expect(result.current).toEqual(useSearchState.getState().keywords);
});

it("typed words must all be in a row, while the field and the marked words stay as typed", async () => {
  open("a");
  mount();
  const input = screen.getByRole("searchbox") as HTMLInputElement;
  fireEvent.change(input, { target: { value: "급여대장  비자금" } });
  fireEvent.submit(input.form as HTMLFormElement);
  await waitFor(() => expect(input.value).toBe("급여대장 비자금"));
  expect(gridRouteFromShell().search).toMatchObject({ keywords: ["급여대장", "비자금"], combine: "all" });
  expect(renderHook(() => useHighlightTerms()).result.current).toEqual(["급여대장", "비자금"]);
  // WHY: provenance: what is saved must find the same rows when it is opened again.
  const saved = formatSearchQuery(useSearchState.getState().keywords);
  open("a", saved);
  expect(gridRouteFromShell().search).toMatchObject({ keywords: ["급여대장", "비자금"], combine: "all" });
  open("a", "급여대장 비자금");
  expect(gridRouteFromShell().search).toMatchObject({ keywords: ["급여대장", "비자금"], combine: "any" });
});

it("a question chosen over an older query is the query the field shows and the request sends", async () => {
  open("a", "older");
  const calls = mount();
  await chooseQuestion();
  const input = screen.getByLabelText("전체 검색어") as HTMLInputElement;
  expect(input.value).toBe('"blue phrase"');
  fireEvent.click(screen.getByRole("button", { name: "닫기" }));
  fireEvent.submit(input.form as HTMLFormElement);
  const route = gridRouteFromShell();
  await fetchSearchRows("a", { search: route.search, extension: useAppStore.getState().route.ext }, 100);
  const request = calls.find((call) => call.url.startsWith("/api/runs/a/search"));
  const params = new URLSearchParams(request?.url.split("?")[1]);
  expect(params.getAll("keyword")).toEqual(["blue phrase"]);
  expect(params.getAll("source")).toEqual(["files"]);
  expect(params.getAll("extension")).toEqual(["zip"]);
});

it("case A's question is neither carried into case B nor saved against it", async () => {
  open("a");
  const calls = mount();
  await chooseQuestion();
  expect(useSearchState.getState().keywords).toEqual(["blue phrase"]);
  open("b");
  expect(useSearchState.getState()).toMatchObject({
    runId: "b",
    keywords: [],
    options: DEFAULT_SEARCH_OPTIONS,
  });
  // Case B's search field does not keep case A's question (PR #162 P2-4).
  expect((screen.getByLabelText("전체 검색어") as HTMLInputElement).value).toBe("");
  fireEvent.click(screen.getByRole("button", { name: "검색 옵션" }));
  fireEvent.change(await screen.findByLabelText("현재 검색 저장"), { target: { value: "B search" } });
  const save = screen.getByRole("button", { name: "저장" });
  expect(save.getAttribute("title")).toBe("저장할 검색어가 없습니다. 먼저 검색어를 입력하세요.");
  fireEvent.click(save);
  expect(calls.some((call) => call.url.includes("case-db"))).toBe(false);
});

it("the save guard holds even when the draft was not reset for the new case", async () => {
  off();
  open("a");
  const calls = mount();
  await chooseQuestion();
  open("b");
  fireEvent.click(screen.getByRole("button", { name: "검색 옵션" }));
  fireEvent.change(await screen.findByLabelText("현재 검색 저장"), { target: { value: "B search" } });
  const save = screen.getByRole("button", { name: "저장" });
  expect(save.getAttribute("title")).toBe("저장할 검색어가 없습니다. 먼저 검색어를 입력하세요.");
  fireEvent.click(save);
  expect(calls.some((call) => call.url === "/api/case-db/saved-searches")).toBe(false);
  off = () => {};
});

it("a search opened from a link, and the one 뒤로 returns to, can be saved as the field shows it", async () => {
  open("b", '"wire transfer"');
  const calls = mount();
  open("b", "invoice");
  open("b", '"wire transfer"');
  fireEvent.click(screen.getByRole("button", { name: "검색 옵션" }));
  fireEvent.change(await screen.findByLabelText("현재 검색 저장"), { target: { value: "B search" } });
  fireEvent.click(screen.getByRole("button", { name: "저장" }));
  await waitFor(() =>
    expect(calls.find((call) => call.url === "/api/case-db/saved-searches")?.body).toMatchObject({
      case_id: "case-b",
      keywords: ["wire transfer"],
    }),
  );
});
