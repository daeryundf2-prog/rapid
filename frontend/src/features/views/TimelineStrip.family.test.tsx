/**
 * WHY: The histogram schema does not apply row conditions, so its total must be distinguished
 * from the grid's family-filtered total.
 */
import { cleanup, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { EMPTY_FILTERS } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { TimelineStrip } from "./TimelineStrip";

const PAYLOAD = {
  total_events: 3,
  parsed_events: 3,
  unparsed_events: 0,
  bucket_seconds: 3600,
  bucket_count: 1,
  range_start: "2026-01-05T00:00:00Z",
  range_end: "2026-01-05T01:00:00Z",
  sources: [{ name: "artifacts", count: 3 }],
  buckets: [{ index: 0, start: "2026-01-05T00:00:00Z", end: "2026-01-05T01:00:00Z", count: 3 }],
};

describe("TimelineStrip", () => {
  beforeEach(() => {
    const hash = "#/case/r1/timeline";
    window.location.hash = hash;
    useAppStore.setState({ route: parseHash(hash) });
    installFetch({ "timeline-histogram": () => jsonResponse(PAYLOAD) });
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    useFilterStore.setState({ filters: EMPTY_FILTERS, report: null });
    window.location.hash = "";
  });

  it("names its total as every family's while a 계열 condition narrows the grid", async () => {
    useFilterStore.setState({ filters: { ...EMPTY_FILTERS, family: ["eventlog"] }, report: null });
    renderWithClient(<TimelineStrip runId="r1" />);
    await waitFor(() =>
      expect(screen.getByTestId("timeline-strip").textContent).toContain("3건 (모든 계열)"),
    );
  });

  it("no note without one", async () => {
    useFilterStore.setState({ filters: EMPTY_FILTERS, report: null });
    renderWithClient(<TimelineStrip runId="r1" />);
    await waitFor(() => expect(screen.getByTestId("timeline-strip").textContent).toContain("3건"));
    expect(screen.getByTestId("timeline-strip").textContent).not.toContain("모든 계열");
  });

  it("says why the buttons that move a range cannot be used on the whole span", async () => {
    renderWithClient(<TimelineStrip runId="r1" />);
    await screen.findByTestId("timeline-strip");
    for (const name of ["이전 구간", "다음 구간", "넓히기", "전체"]) {
      const button = screen.getByRole("button", { name });
      expect(button.getAttribute("aria-disabled")).toBe("true");
      const reason = document.getElementById(button.getAttribute("aria-describedby") ?? "");
      expect(reason?.textContent).toContain("기간을 좁힌 뒤에");
    }
  });
});
