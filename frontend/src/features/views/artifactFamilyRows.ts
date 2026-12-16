import type { Route } from "../../router";

export const FAMILY_FILTER_COLUMN = "catalog_family";
export const UNCLASSIFIED_FAMILY = "__unclassified__";

/** The chart counts the whole run. One navigation replaces all prior row conditions. */
export function artifactFamilyRowsRoute(runId: string, familyIds: readonly string[]): Route {
  return {
    runId,
    collection: "artifacts",
    cf: [{ col: FAMILY_FILTER_COLUMN, op: ":", value: familyIds.join("|") }],
  };
}
