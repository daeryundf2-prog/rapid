import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { EarlierDecisions } from "./EarlierDecisions";

const RUN = "run-1";
const entry = (id: string, more: object = {}) => ({
  id,
  source: "mark",
  reason: "증거가 달라졌습니다",
  title: `${id}.txt`,
  path: `C:/${id}.txt`,
  status: "relevant",
  tags: [],
  note: "송금",
  include_in_report: true,
  row_now: { collection: "files", kind: "", locator: "/candidates/3" },
  why_no_row: "",
  ...more,
});

afterEach(cleanup);

it("lists earlier decisions with the reason and attaches one only after the examiner's answer", async () => {
  let entries = [entry("a"), entry("b", { row_now: null, why_no_row: "행이 없습니다" })];
  const sent: unknown[] = [];
  let asked = 0;
  installFetch({
    "/earlier-decisions": (_url: URL, init?: RequestInit) => {
      if (init?.method === "POST") {
        sent.push(JSON.parse(String(init.body)));
        entries = entries.slice(1);
        return jsonResponse({ answered: 1, refused: [] });
      }
      asked += 1;
      return jsonResponse({
        outputs_id: "o1",
        total: entries.length,
        in_report: entries.length,
        by_reason: [{ reason: "증거가 달라졌습니다", count: entries.length }],
        entries,
      });
    },
  });
  renderWithClient(<EarlierDecisions runId={RUN} />);
  const section = await screen.findByTestId("earlier-decisions");
  expect(within(section).getByRole("heading").textContent).toBe("다시 확인할 이전 판정 2건");
  expect(section.textContent).toContain("증거가 달라졌습니다: 2건");
  expect(section.textContent).toContain("행이 없습니다");
  expect(sent).toEqual([]);
  expect(within(section).getByRole("link", { name: "지금 행 열기" }).getAttribute("href")).toContain(RUN);
  fireEvent.click(within(section).getByRole("button", { name: "확인했음, 지금 행에 붙이기" }));
  await waitFor(() => expect(within(section).getByRole("heading").textContent).toContain("1건"));
  expect(sent).toEqual([{ answer: "confirm", ids: ["a"], outputs_id: "o1" }]);
  expect(section.textContent).not.toContain("a.txt");
  // WHY: the server looks for the present rows of the whole evidence again on every request.
  expect(asked).toBe(1);
});

it("shows the decisions of the original run beyond the first 200, which have no answer", async () => {
  const entries = Array.from({ length: 230 }, (_, n) =>
    entry(`n${n}`, { source: "original", row_now: null, why_no_row: "원래 결과에서 확인하세요" }),
  );
  installFetch({
    "/earlier-decisions": () =>
      jsonResponse({ outputs_id: "o", total: 230, in_report: 0, by_reason: [], entries }),
  });
  renderWithClient(<EarlierDecisions runId={RUN} />);
  fireEvent.click(await screen.findByRole("button", { name: "다음 30건 더 보기" }));
  expect(screen.getByText("n229.txt")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

it("shows nothing when every decision is attached", async () => {
  const calls = installFetch({
    "/earlier-decisions": () =>
      jsonResponse({ outputs_id: "o", total: 0, in_report: 0, by_reason: [], entries: [] }),
  });
  renderWithClient(<EarlierDecisions runId={RUN} />);
  await waitFor(() => expect(calls).toHaveLength(1));
  expect(screen.queryByTestId("earlier-decisions")).toBeNull();
});
