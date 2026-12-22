import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resetAppStore } from "../../state/store";
import { FlagConditions } from "../filters/FilterPopover";
import { normalizeCatalog, setCatalog } from "../flags/catalog";
import { hexRangeHandler, installFetch } from "../viewer/testSupport";
import { HexView } from "../viewer/views/HexView";
import { DisclosuresCard } from "./cards";

afterEach(() => {
  cleanup();
  setCatalog(null);
  vi.unstubAllGlobals();
});

describe("a shortened list says how many entries it leaves out", () => {
  it("run warnings beyond 100", () => {
    const warnings = Array.from({ length: 130 }, (_, i) => ({ step: "timeline", message: `m${i}` }));
    const { container, rerender } = render(<DisclosuresCard items={[]} warnings={warnings} />);
    expect(container.querySelector(".dash-issues")?.lastElementChild?.textContent).toBe(
      "외 30건이 더 있습니다",
    );
    rerender(<DisclosuresCard items={[]} warnings={warnings.slice(0, 100)} />);
    expect(container.textContent).not.toContain("더 있습니다");
  });

  it("matching 특이사항 rules beyond 40, and rules that are never evaluated", () => {
    resetAppStore();
    const rules = Array.from({ length: 45 }, (_, i) => ({
      id: `x.rule_${i}`,
      grade: "C",
      label_ko: `지표 ${i}`,
      status: i === 44 ? "unsupported" : "verified",
    }));
    setCatalog(normalizeCatalog({ version: "t", families: [{ id: "x", types: ["x"] }], rules }));
    render(<FlagConditions />);
    const search = screen.getByLabelText("특이사항 지표 검색");
    fireEvent.change(search, { target: { value: "x.rule" } });
    expect(screen.getAllByRole("checkbox")).toHaveLength(40);
    expect(screen.getByText(/^외 5개 지표가 더 일치합니다/)).toBeTruthy();
    fireEvent.change(search, { target: { value: "x.rule_44" } });
    expect(screen.getByText(/판정 안 함: 수집하지 않는 값/)).toBeTruthy();
  });

  it("file signatures beyond 12", async () => {
    // WHY: "MZ" (0x4d 0x5a) at every 16-byte record gives one signature per hex row.
    installFetch({
      "source-hex-range": hexRangeHandler(320, (i) => (i % 16 === 0 ? 0x4d : i % 16 === 1 ? 0x5a : 0)),
    });
    const { container } = render(<HexView runId="r1" path="C:/e/a.bin" size={320} />);
    await waitFor(() => expect(container.querySelectorAll(".hex-sig-chip")).toHaveLength(12));
    expect(container.querySelector(".hex-legend")?.lastElementChild?.textContent).toMatch(/^외 \d+개$/);
  });
});
