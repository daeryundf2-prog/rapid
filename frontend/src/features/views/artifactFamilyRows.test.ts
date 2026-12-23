import { afterEach, expect, it, vi } from "vitest";
import { parseHash, serializeRoute } from "../../router";
import {
  activeChips,
  applyFiltersToQuery,
  filtersFromRoute,
  partitionFilters,
  removeChip,
} from "../filters/filterModel";
import { collectionQueryKey } from "../grid/collectionQueryKey";
import { artifactsCollection } from "../grid/columns/artifacts";
import { FAMILY_FILTER_COLUMN, UNCLASSIFIED_FAMILY } from "./artifactFamilyRows";

afterEach(() => vi.unstubAllGlobals());

it("round-trips a family group to the grid, with one removable scope chip", async () => {
  const ids = ["eventlog", UNCLASSIFIED_FAMILY];
  const cf = [{ col: FAMILY_FILTER_COLUMN, op: ":" as const, value: ids.join("|") }];
  const route = parseHash(serializeRoute({ runId: "sample", collection: "artifacts", cf }));
  const filters = filtersFromRoute(route);
  const ref = { id: "artifacts" } as const;
  const base = { ref, offset: 0, limit: 50 };
  const plan = partitionFilters(ref, filters);
  expect(plan.serverLabels).toEqual(["계열"]);
  expect(plan.clientColumns).toEqual([]);
  const chips = activeChips(filters, (value) => value);
  expect(chips.map((chip) => chip.label)).toEqual(["계열 이벤트 로그, 미분류"]);
  const [chip] = chips;
  if (!chip) throw new Error("missing family filter chip");
  expect(removeChip(filters, chip).columns).toEqual([]);

  const query = applyFiltersToQuery(base, filters);
  expect(collectionQueryKey("sample", query, 50)).not.toEqual(collectionQueryKey("sample", base, 50));
  const requests: URL[] = [];
  vi.stubGlobal("fetch", async (url: string) => {
    requests.push(new URL(url, window.location.origin));
    return Response.json({ artifacts: {}, cross_kind: { order: [], matched: 0 } });
  });
  await artifactsCollection.fetch("sample", query);
  expect(requests).toHaveLength(1);
  expect(requests[0]?.pathname).toBe("/api/runs/sample/artifacts");
  expect(requests[0]?.searchParams.getAll("catalog_family")).toEqual(ids);
  expect(requests[0]?.searchParams.get("view")).toBe("list");
});
