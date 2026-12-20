// WHY: run_review.py and review_undo.py read this same JSON, so server and console share one verdict vocabulary.
import { unnamed_reviewers, verdict_statuses } from "../../../rapidtriage/core/review_vocabulary.json";
import type { ReviewStatus } from "./collection";

export const VERDICT_SHOWN_AS: ReadonlyMap<string, ReviewStatus> = new Map(
  Object.entries(verdict_statuses as Record<string, ReviewStatus>),
);

export const UNNAMED_REVIEWERS: ReadonlySet<string> = new Set(unnamed_reviewers);
