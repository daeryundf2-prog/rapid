import type { GridRow } from "../../contracts/collection";
import { inReportOf } from "../grid/reviewActions";

/** WHY: the verdict is read from the evidence row itself: the list changes it at the key press and after a refresh. */
export function hasVerdict(row: GridRow | null, action: string): boolean {
  if (!row) return false;
  if (action === "bookmark") return row.tags.includes("북마크");
  if (action === "include-in-report") return inReportOf(row);
  return row.reviewStatus === action;
}
