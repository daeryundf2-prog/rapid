// biome-ignore-all lint/a11y: tests drive ARIA widgets through their DOM roles
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseHash } from "../../router";
import { resetAppStore } from "../../state/store";
import { queryWrapper } from "../grid/testSupport";
import { normalizeFilters, saveCondition, savedConditions } from "./conditionMemory";
import { FilterBar } from "./FilterBar";
import { clientOnlyFilters, EMPTY_FILTERS, partitionFilters } from "./filterModel";
import { useFilterStore } from "./filterStore";
import { serverConditionParams } from "./rowConditions";

beforeEach(() => {
  window.localStorage.clear();
  resetAppStore({ route: { runId: "r1", collection: "review" } });
});
afterEach(() => cleanup());

describe("saved condition sets", () => {
  it("keep the exact record-field filters their name shows", () => {
    const filters = { ...EMPTY_FILTERS, fields: { browser: ["Chrome"] }, types: ["browser-history-visit"] };
    saveCondition("브라우저 Chrome", filters);
    expect(savedConditions()[0]?.filters.fields).toEqual({ browser: ["Chrome"] });
    expect(normalizeFilters({ fields: { browser: ["", 3], unknown: ["x"] } }).fields).toBeUndefined();
  });
});

describe("time bounds", () => {
  it("a date-only end includes that whole day on every listing", () => {
    for (const timeline of [false, true]) {
      const params = serverConditionParams({ from: "2025-05-30", to: "2025-05-30" }, "utc", {
        time: true,
        geo: false,
        timeline,
      });
      expect(Date.parse(String(params.to))).toBeGreaterThanOrEqual(Date.parse("2025-05-30T23:59:59Z"));
    }
  });
});

describe("two extension conditions", () => {
  const column = { col: "extension", op: ":" as const, value: "hwp" };
  it("the 확장자 column filter narrows the bar's extensions, like the 유형 column", () => {
    for (const id of ["files", "search"] as const) {
      const filters = { ...EMPTY_FILTERS, ext: ["pdf", "hwp"], columns: [column] };
      const plan = partitionFilters({ id }, filters);
      expect(plan.server.extension).toEqual(["hwp"]);
      const none = { ...filters, ext: ["pdf"] };
      const disjoint = partitionFilters({ id }, none);
      expect(disjoint.server.extension).toEqual(["pdf"]);
      expect(clientOnlyFilters(none, disjoint).columns).toEqual([column]);
    }
  });

  it("a files 유형 and 확장자 column pair never becomes an either-or request", () => {
    const type = { col: "type", op: ":" as const, value: "pdf" };
    for (const columns of [
      [type, column],
      [column, type],
    ]) {
      const { server, clientColumns } = partitionFilters({ id: "files" }, { ...EMPTY_FILTERS, columns });
      expect([...(server.artifactTypes ?? []), ...(server.extension ?? [])]).toHaveLength(1);
      expect(clientColumns).toHaveLength(1);
    }
  });
});

describe("Korean IME", () => {
  const bar = (onReturnToGrid = vi.fn(), onQuery = vi.fn()) => {
    render(
      <FilterBar
        filterRef={createRef<HTMLInputElement>()}
        query=""
        onQuery={onQuery}
        onReturnToGrid={onReturnToGrid}
        variant="review"
      />,
      { wrapper: queryWrapper().wrapper },
    );
    return { onReturnToGrid, onQuery };
  };

  it("the Enter that ends a composition does not add a half-typed tag", () => {
    bar();
    const input = screen.getByRole("combobox", { name: "태그" });
    fireEvent.change(input, { target: { value: "중요" } });
    fireEvent.keyDown(input, { key: "Enter", isComposing: true, keyCode: 229 });
    expect(useFilterStore.getState().filters.tags).toEqual([]);
    expect((input as HTMLInputElement).value).toBe("중요");
    fireEvent.keyDown(input, { key: "Enter" });
    expect(useFilterStore.getState().filters.tags).toEqual(["중요"]);
  });

  it("the Enter / Escape of a composition neither leaves nor clears the search box", () => {
    const { onReturnToGrid } = bar();
    const input = screen.getByRole("searchbox", { name: "이 목록에서 찾기" });
    fireEvent.change(input, { target: { value: "비자금" } });
    fireEvent.keyDown(input, { key: "Enter", isComposing: true, keyCode: 229 });
    expect(onReturnToGrid).not.toHaveBeenCalled();
    fireEvent.keyDown(input, { key: "Escape", isComposing: true, keyCode: 229 });
    expect((input as HTMLInputElement).value).toBe("비자금");
  });
});

describe("links", () => {
  it("a row= cut in the middle of an escape opens the list instead of failing to start", () => {
    const route = parseHash("#/case/r1/explore/files?row=files%7C%7C%2Fcandidates%2F1%E3%8&q=x");
    expect(route).toMatchObject({ runId: "r1", collection: "files", q: "x" });
  });
});
