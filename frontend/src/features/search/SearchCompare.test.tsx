import { cleanup, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import type { SearchCountState } from "./counts";
import { SearchCompare } from "./SearchCompare";

afterEach(cleanup);

function row(totals: Array<SearchCountState | undefined>, search: string): Array<string | null> {
  installFetch({ "/search/index": () => jsonResponse({ status: "none", doc_count: 0, building: null }) });
  const searches = ["alpha", "beta"];
  renderWithClient(
    <SearchCompare
      id="c"
      runId="r1"
      searches={searches}
      totals={totals}
      indexQuery={(list) => list.join(" ")}
      hideHashLists={[]}
      searchText={(search) => search}
      onShow={() => {}}
    />,
  );
  const line = screen.getByRole("rowheader", { name: search }).closest("tr") as HTMLElement;
  // WHY: evidence is counted per domain; the last cell is the only domain column (eventlog).
  return within(line)
    .getAllByRole("cell")
    .map((cell) => cell.textContent);
}

const counted = (count: number | null, exact: boolean, domain: number, error: string | null = null) =>
  ({
    counting: false,
    result: { count, exact, byDomain: domain ? [["eventlog", domain]] : [], error },
  }) as unknown as SearchCountState;

describe("SearchCompare domain numbers", () => {
  it("shows no 0 for a search that was not counted", () => {
    expect(row([counted(5, true, 5), counted(null, false, 0, "시간 초과")], "beta").at(-1)).toBe("-");
    cleanup();
    expect(row([counted(5, true, 5), undefined], "beta").at(-1)).toBe("-");
  });

  it("marks the numbers of a count that stopped early as lower bounds, 0 included", () => {
    expect(row([counted(5, false, 5), counted(7, true, 7)], "alpha").at(-1)).toBe("5+");
    cleanup();
    expect(row([counted(5, true, 5), counted(0, false, 0)], "beta").at(-1)).toBe("0+");
    cleanup();
    expect(row([counted(5, true, 5), counted(0, true, 0)], "beta").at(-1)).toBe("0");
  });
});
