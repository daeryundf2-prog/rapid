import type { ReviewBatchTarget } from "../../../api/collections";
import type { GridRow } from "../../../contracts/collection";
import { type MarkAddress, reviewKey } from "../../review/markVersions";
import { baseName, str } from "../columns/common";

/**
 * WHY: A bookmark identifies a source record by its source alias and JSON pointer. A row without that
 * address cannot be bookmarked.
 */
export function bookmarkTarget(row: GridRow): { source: string; pointer: string } | null {
  if (row.ref.collection === "review") return reviewRowTarget(row);
  const raw = row.fields.pointer ? str(row.fields.pointer) : row.ref.locator;
  /*
   * WHY: A search locator such as "docs-index:/results/3" includes a scheme outside the source record’s
   * JSON pointer.
   */
  const pointer = raw.includes(":/") ? raw.slice(raw.indexOf(":/") + 1) : raw;
  if (!pointer.startsWith("/")) return null;
  /*
   * WHY: The docs.json format shares the /candidates/ prefix with files (parser-quality r1), so the
   * collection, or for a run-search hit the output it came from, disambiguates them.
   */
  if (row.ref.collection === "docs") return { source: "docs", pointer };
  if (pointer.startsWith("/candidates/"))
    return { source: row.ref.source === "documents" ? "docs" : "files", pointer };
  if (pointer.startsWith("/inventory/")) return { source: "files", pointer };
  if (pointer.startsWith("/results/")) return { source: "docs", pointer };
  if (pointer.startsWith("/events/")) return { source: "timeline", pointer };
  if (pointer.startsWith("/indicators/") || pointer.startsWith("/ioc_scanner_hits/")) {
    return { source: "indicators", pointer };
  }
  if (pointer.startsWith("/artifacts/") && row.ref.kind)
    return { source: `artifacts:${row.ref.kind}`, pointer };
  return null;
}

/**
 * WHY: A review-board bookmark points back to its original source record. Its board address identifies a
 * different row.
 */
function reviewRowTarget(row: GridRow): { source: string; pointer: string } | null {
  const pointer = str(row.fields.pointer);
  if (!pointer.startsWith("/")) return null;
  const command = str(row.fields.sourceCommand);
  if (command.startsWith("artifacts:")) return { source: command, pointer };
  const fileMatch = /artifacts[_-]([A-Za-z0-9_-]+)/.exec(baseName(str(row.fields.sourceFile)));
  if (fileMatch?.[1]) return { source: `artifacts:${fileMatch[1]}`, pointer };
  if (["files", "docs", "timeline", "indicators"].includes(command)) return { source: command, pointer };
  return null;
}

function isCaseDbRow(row: GridRow): boolean {
  return typeof row.ref.caseDbId === "number" && typeof row.fields.targetType === "string";
}

/**
 * WHY: The case DB needs the collection, kind and locator to distinguish source records with the same JSON
 * pointer.
 */
export function reviewLocatorTarget(
  row: GridRow,
): { collection: string; kind: string; locator: string } | null {
  // WHY: Each analysis uses its own /rows/ namespace, so the analysis ID is part of row identity.
  if (row.ref.collection === "analysis") {
    return row.ref.kind && row.ref.locator.startsWith("/rows/")
      ? { collection: "analysis", kind: row.ref.kind, locator: row.ref.locator }
      : null;
  }
  const target = bookmarkTarget(row);
  if (!target) return null;
  if (target.source.startsWith("artifacts:")) {
    return {
      collection: "artifacts",
      kind: target.source.slice("artifacts:".length),
      locator: target.pointer,
    };
  }
  return { collection: target.source, kind: "", locator: target.pointer };
}

/** WHY: a verdict on an analysis result row keeps the analysis ID as its kind, so the board row names its source record. */
export function exportTargetOf(row: GridRow): { collection: string; kind: string; locator: string } | null {
  const pointer = str(row.fields.pointer);
  if (row.ref.collection === "review" && row.ref.kind && pointer.startsWith("/rows/"))
    return { collection: "analysis", kind: row.ref.kind, locator: pointer };
  return reviewLocatorTarget(row);
}

export function reviewTargetOf(row: GridRow): ReviewBatchTarget | null {
  if (isCaseDbRow(row))
    return { target_type: str(row.fields.targetType), target_id: String(row.ref.caseDbId) };
  const located = reviewLocatorTarget(row);
  if (!located) return null;
  return located.kind
    ? { collection: located.collection, kind: located.kind, locator: located.locator }
    : { collection: located.collection, locator: located.locator };
}

/** WHY: Pending verdict versions follow the stored row identity, which may be known only by its run locator. */
export function markAddress(target: ReviewBatchTarget): MarkAddress {
  return "target_type" in target
    ? { target: `${target.target_type}:${target.target_id}` }
    : { locator: reviewKey(target.collection, target.kind ?? "", target.locator) };
}
