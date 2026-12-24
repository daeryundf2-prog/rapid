import type { ReviewMarkBody } from "../../../api/collections";
import type { GridRow, ReviewStatus } from "../../../contracts/collection";
import type { MarkAction } from "../../../contracts/viewer";
import type { TagAction } from "../../../telemetry/telemetry";

export type BatchAction = MarkAction | "tag" | "extract" | UnmarkAction;

/**
 * WHY: The case DB stores an undecided verdict as `unreviewed` (core/case.py REVIEW_STATUSES). Report
 * inclusion is a separate flag.
 */
export type UnmarkAction = "clear-review" | "remove-from-report";

/** WHY: Clearing a verdict must preserve bookmark tags, which may have been assigned independently. */
export function unmarkActionOf(action: string): UnmarkAction | null {
  if (action === "relevant" || action === "needs-review" || action === "excluded") return "clear-review";
  if (action === "include-in-report") return "remove-from-report";
  return null;
}

export const MARK_LABELS: Record<BatchAction, string> = {
  relevant: "관련",
  "needs-review": "재검토",
  excluded: "제외",
  "include-in-report": "보고서 포함",
  bookmark: "북마크",
  tag: "태그",
  extract: "추출",
  "clear-review": "선별 해제",
  "remove-from-report": "보고서 포함 해제",
};

export interface MarkPayload {
  review_status?: string;
  status?: string;
  include_in_report?: boolean;
  tags?: string[];
  note?: string;
}

export function markBody(action: BatchAction, tag?: string): MarkPayload {
  switch (action) {
    case "relevant":
      return { review_status: "relevant", status: "relevant" };
    case "needs-review":
      return { review_status: "needs-review", status: "needs-review" };
    case "excluded":
      return { review_status: "excluded", status: "excluded", include_in_report: false };
    case "include-in-report":
      return { include_in_report: true };
    case "clear-review":
      return { review_status: "unreviewed", status: "unreviewed" };
    case "remove-from-report":
      return { include_in_report: false };
    case "tag":
      return { tags: tag ? [tag] : [] };
    default:
      return { tags: ["북마크"] };
  }
}

/** WHY: The pending verdict must show the same status and report membership that the server will store. */
export function optimisticPatch(action: BatchAction, tag?: string): (row: GridRow) => GridRow {
  return (row) => {
    switch (action) {
      case "relevant":
      case "needs-review":
        return { ...row, reviewStatus: action as ReviewStatus };
      case "excluded":
        return { ...row, reviewStatus: action, fields: { ...row.fields, includeInReport: false } };
      case "include-in-report":
        return {
          ...row,
          reviewStatus: row.reviewStatus ?? "include-in-report",
          fields: { ...row.fields, includeInReport: true },
        };
      case "clear-review":
        return {
          ...row,
          reviewStatus: row.fields.includeInReport === true ? "include-in-report" : null,
        };
      case "remove-from-report":
        return {
          ...row,
          reviewStatus: row.reviewStatus === "include-in-report" ? null : row.reviewStatus,
          fields: { ...row.fields, includeInReport: false },
        };
      case "tag":
        return tag && !row.tags.includes(tag) ? { ...row, tags: [...row.tags, tag] } : row;
      case "bookmark":
        return row.tags.includes("북마크") ? row : { ...row, tags: [...row.tags, "북마크"] };
      default:
        return row;
    }
  };
}

/**
 * WHY: The telemetry schema uses a fixed action vocabulary across review surfaces, including different
 * controls for the same mark.
 */
export function tagActionOf(action: Exclude<BatchAction, "extract">): TagAction {
  switch (action) {
    case "tag":
      return "tag";
    case "relevant":
      return "relevant";
    case "excluded":
      return "irrelevant";
    case "bookmark":
    case "include-in-report":
      return "bookmark";
    case "clear-review":
    case "remove-from-report":
      return "untag";
    case "needs-review":
      return "other";
    default: {
      const unreachable: never = action;
      return unreachable;
    }
  }
}

export function caseDbMark(action: BatchAction, tag?: string): ReviewMarkBody {
  switch (action) {
    case "relevant":
    case "needs-review":
      return { status: action };
    case "excluded":
      return { status: "excluded", include_in_report: false };
    case "include-in-report":
      return { include_in_report: true };
    case "clear-review":
      return { status: "unreviewed" };
    case "remove-from-report":
      return { include_in_report: false };
    case "tag":
      return { add_tags: tag ? [tag] : [] };
    default:
      return { add_tags: ["북마크"] };
  }
}

/**
 * WHY: F17 undo must preserve verdict fields an independent edit could have changed since the original
 * action.
 */
export function changedReviewFields(action: BatchAction): {
  status: boolean;
  report: boolean;
  tags: boolean;
} {
  switch (action) {
    case "relevant":
    case "needs-review":
    case "clear-review":
      return { status: true, report: false, tags: false };
    case "excluded":
      // WHY: Excluding evidence also removes it from the report. Undo needs both prior values.
      return { status: true, report: true, tags: false };
    case "include-in-report":
    case "remove-from-report":
      return { status: false, report: true, tags: false };
    case "bookmark":
    case "tag":
      return { status: false, report: false, tags: true };
    default:
      return { status: false, report: false, tags: false };
  }
}

const EXCLUSIVE_STATUSES: ReadonlySet<string> = new Set(["relevant", "needs-review", "excluded"]);

/**
 * WHY: The case DB stores the exclusive verdict separately from report membership and uses `unreviewed`
 * for an undecided row.
 */
export function storedStatusOf(row: GridRow): string {
  return row.reviewStatus && EXCLUSIVE_STATUSES.has(row.reviewStatus) ? row.reviewStatus : "unreviewed";
}

/**
 * WHY: Imported rows can represent report membership with a flag or a derived status. Undo must preserve
 * either representation of the evidence selection.
 */
export function inReportOf(row: GridRow): boolean {
  return row.fields.includeInReport === true || row.reviewStatus === "include-in-report";
}

/**
 * WHY: A local undo must restore the same verdict fields as the persisted undo, preserving the row’s other
 * fields.
 */
export function restoredPatch(before: GridRow, action: BatchAction): (row: GridRow) => GridRow {
  const changed = changedReviewFields(action);
  return (row) => {
    const next: GridRow = { ...row, fields: { ...row.fields } };
    if (changed.status || changed.report) next.reviewStatus = before.reviewStatus;
    if (changed.report) {
      if (Object.hasOwn(before.fields, "includeInReport")) {
        next.fields.includeInReport = before.fields.includeInReport;
      } else {
        delete next.fields.includeInReport;
      }
    }
    if (changed.tags) next.tags = [...before.tags];
    return next;
  };
}

const VERDICT_LABELS: Partial<Record<BatchAction, string>> = {
  relevant: "관련 있음",
  "needs-review": "재검토",
  excluded: "제외",
  bookmark: "북마크",
  "include-in-report": "보고서 포함",
  "clear-review": "판정 해제",
  "remove-from-report": "보고서 포함 해제",
};

export function verdictLabel(action: BatchAction, tag?: string): string {
  if (action === "tag") return tag ? `태그 '${tag}'` : "태그";
  return VERDICT_LABELS[action] ?? action;
}
