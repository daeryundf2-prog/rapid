import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import {
  EMPTY_CATALOG_FOR_TESTS,
  getCatalog,
  getCatalogSource,
  setCatalog,
  useFamilyCatalogLoader,
} from "./catalog";

const srcRoot = resolve(__dirname, "../..");

describe("initial bundle code-splitting invariants (review #24)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    setCatalog(null);
  });

  it("catalog.ts loads families.fallback.json dynamically instead of statically bundling it", () => {
    const source = readFileSync(resolve(srcRoot, "features/flags/catalog.ts"), "utf8");
    expect(source).not.toMatch(/^\s*import\s+[^;]*families\.fallback\.json/m);
    expect(source).toMatch(/import\(["']\.\/families\.fallback\.json["']\)/);
  });

  it("Landing.tsx does not statically import CasePicker", () => {
    const source = readFileSync(resolve(srcRoot, "features/case/Landing.tsx"), "utf8");
    expect(source).not.toMatch(/from\s+["']\.\/CasePicker["']/);
  });

  it("ReviewReportStage.tsx lazy-loads DataGrid instead of statically importing it", () => {
    const source = readFileSync(resolve(srcRoot, "features/stages/ReviewReportStage.tsx"), "utf8");
    expect(source).not.toMatch(/^\s*import\s+[^;]*from\s+["']\.\.\/grid\/DataGrid["']/m);
    expect(source).toMatch(/import\(["']\.\.\/grid\/DataGrid["']\)/);
  });

  it("useFamilyCatalogLoader dynamically loads families.fallback.json when /api/meta/families fails", async () => {
    setCatalog(EMPTY_CATALOG_FOR_TESTS, "fallback");
    installFetch({
      "/api/meta/families": () => jsonResponse({ detail: "not found" }, 404),
    });
    const { wrapper } = queryWrapper();
    renderHook(() => useFamilyCatalogLoader(true), { wrapper });

    await waitFor(() => expect(getCatalog().families.length).toBeGreaterThan(20));
    expect(getCatalogSource()).toBe("fallback");
  });
});
