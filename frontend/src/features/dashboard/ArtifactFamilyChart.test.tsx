import { cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { resetAppStore, useAppStore } from "../../state/store";
import { mockFetch, renderWithQuery } from "../case/testUtils";
import { ArtifactFamilyChart } from "./ArtifactFamilyChart";

const endpoint = "GET /api/runs/sample/artifact-family-counts";
const families = [
  { id: "browser", label: "브라우저", count: 8 },
  { id: "device", label: "장치", count: 7 },
  { id: "file", label: "파일", count: 6 },
  { id: "mail", label: "메일", count: 5 },
  { id: "__unclassified__", label: "미분류", count: 4 },
  { id: "archive", label: "압축", count: 4 },
  { id: "registry", label: "레지스트리", count: 4 },
  { id: "system", label: "시스템", count: 4 },
];

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("아티팩트 계열별 행 수", () => {
  it("uses one zero-based scale, including a 기타 bar larger than any individual family", async () => {
    const { calls } = mockFetch({
      [endpoint]: {
        total_rows: 42,
        families,
        unclassified_types: [
          { artifact_type: null, count: 3 },
          { artifact_type: "sample-new-type", count: 1 },
        ],
      },
    });
    resetAppStore({
      route: { runId: "sample", collection: "intake", q: "이전 검색", from: "2025-01-01", partial: true },
    });
    renderWithQuery(<ArtifactFamilyChart runId="sample" />);
    await screen.findByText("전체 처리 작업 기준 · 아티팩트 42행");
    expect(calls.map(({ url }) => url)).toEqual(["/api/runs/sample/artifact-family-counts"]);
    const bars = within(screen.getByRole("list", { name: "계열별 아티팩트 행 수" })).getAllByRole("button");
    expect(bars).toHaveLength(6);
    const widths = bars.map((bar) =>
      Number.parseFloat(bar.querySelector<HTMLElement>(".dash-day-fill")?.style.width ?? ""),
    );
    expect(widths[0]).toBeCloseTo((8 / 12) * 100);
    expect(widths[5]).toBe(100);
    expect(bars.every((bar) => bar.tagName === "BUTTON" && bar.tabIndex === 0)).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "브라우저 8행 열기" }));
    const rowRoute = (value: string) => ({
      runId: "sample",
      collection: "artifacts",
      cf: [{ col: "catalog_family", op: ":", value }],
    });
    expect(useAppStore.getState().route).toEqual(rowRoute("browser"));
    fireEvent.click(screen.getByRole("button", { name: "기타 12행 열기" }));
    expect(useAppStore.getState().route).toEqual(rowRoute("archive|registry|system"));

    fireEvent.click(screen.getByText("계열별 표와 기타 내역"));
    const table = within(screen.getByRole("table", { name: "전체 처리 작업의 계열별 아티팩트 행 수" }));
    const rows = table.getAllByRole("row");
    expect(rows).toHaveLength(families.length + 2);
    expect(rows.slice(1, -1).map((row) => Number(within(row).getAllByRole("cell")[0]?.textContent))).toEqual(
      families.map(({ count }) => count),
    );
    expect(within(table.getByRole("row", { name: /합계/ })).getByText("42")).toBeTruthy();
    fireEvent.click(table.getByRole("button", { name: "레지스트리 원본 행 열기" }));
    expect(useAppStore.getState().route).toEqual(rowRoute("registry"));
    fireEvent.click(table.getByRole("button", { name: "미분류 원본 행 열기" }));
    expect(useAppStore.getState().route).toEqual(rowRoute("__unclassified__"));

    fireEvent.click(screen.getByText("미분류 유형 내역"));
    expect(screen.getByText("유형 없음 · 3행")).toBeTruthy();
    expect(screen.getByText("sample-new-type · 1행")).toBeTruthy();
  });

  it("shows an explicit zero and no drilldown when there are no rows", async () => {
    mockFetch({ [endpoint]: { total_rows: 0, families: [], unclassified_types: [] } });
    renderWithQuery(<ArtifactFamilyChart runId="sample" />);
    await screen.findByText("전체 처리 작업 기준 · 아티팩트 0행");
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });

  it("keeps an unavailable count distinct from zero and offers a retry", async () => {
    mockFetch({ [endpoint]: new Response('{"detail":"집계할 수 없습니다"}', { status: 409 }) });
    renderWithQuery(<ArtifactFamilyChart runId="sample" />);
    await screen.findByRole("button", { name: "집계 다시 시도" });
    expect(screen.queryByText(/아티팩트 0행/)).toBeNull();
  });
});
