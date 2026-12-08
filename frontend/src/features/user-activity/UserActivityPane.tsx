// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like DerivedPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
/** WHY: activity rows span several artifact kinds (core/user_activity.py ARTIFACT_ACTION_MAP), its own pane. */

import { useQuery } from "@tanstack/react-query";
import { useId } from "react";
import { ApiError } from "../../api/client";
import { useRoute, useTimezone } from "../../state/hooks";
import {
  directInferredChipText,
  USER_ACTIVITY_COLUMNS,
  userCellTooltip,
} from "../grid/columns/userActivityColumns";
import { fetchUserActivityRows, fetchUserActivitySummary, userActivitySummaryKey } from "./api";
import "../derived/derived.css";

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : "사용자 행위를 불러오지 못했습니다";
}

export function UserActivityPane() {
  const { route, navigate } = useRoute();
  const runId = route.runId ?? "";
  const category = typeof route.kind === "string" ? route.kind : undefined;
  const headingId = useId();
  const { timezone } = useTimezone();

  const summary = useQuery({
    queryKey: userActivitySummaryKey(runId),
    queryFn: ({ signal }) => fetchUserActivitySummary(runId, signal),
    enabled: Boolean(runId),
    retry: false,
  });

  const rows = useQuery({
    queryKey: ["user-activity-rows", runId, category ?? ""],
    queryFn: ({ signal }) => fetchUserActivityRows(runId, { action: category }, signal),
    enabled: Boolean(runId),
    retry: false,
  });

  if (!runId) return null;

  const categories = summary.data?.categories ?? [];
  const activeCategory = categories.find((item) => item.id === category);

  return (
    <section className="derived-pane" aria-labelledby={headingId} data-testid="user-activity-pane">
      <div className="derived-head">
        <h2 id={headingId} className="derived-title">
          사용자 행위{activeCategory ? ` · ${activeCategory.label}` : ""}
        </h2>
        <nav className="derived-tabs" aria-label="사용자 행위 범주">
          {categories.map((item) => (
            <button
              key={item.id}
              type="button"
              className="derived-tab"
              aria-current={item.id === category ? "page" : undefined}
              onClick={() => navigate({ runId, collection: "user-activity", kind: item.id })}
            >
              {item.label}
              <span className="derived-tab-count">{item.count.toLocaleString("ko-KR")}</span>
              {" · "}
              {directInferredChipText(item.direct_count, item.inferred_count)}
            </button>
          ))}
        </nav>
      </div>
      {summary.isError ? (
        <p className="derived-notice" role="note">
          {errorText(summary.error)}
        </p>
      ) : null}
      <div
        role="grid"
        className="derived-grid"
        aria-label="사용자 행위 표"
        data-testid="user-activity-grid"
        style={{ gridTemplateColumns: USER_ACTIVITY_COLUMNS.map(() => "1fr").join(" ") }}
      >
        <div role="row" className="derived-row derived-row-head">
          {USER_ACTIVITY_COLUMNS.map((col) => (
            <div key={col.id} role="columnheader" className="derived-cell derived-head-cell">
              {col.header}
            </div>
          ))}
        </div>
        {(rows.data?.rows ?? []).map((row) => (
          <div
            key={`${row.time}:${row.user}:${row.action}:${row.target}:${row.basis}`}
            role="row"
            className="derived-row"
          >
            {USER_ACTIVITY_COLUMNS.map((col) => (
              <div
                key={col.id}
                role="gridcell"
                className={`derived-cell${col.mono ? " derived-mono" : ""}`}
                title={col.id === "user" ? userCellTooltip(row) : col.text(row, timezone)}
              >
                {col.text(row, timezone) || <span className="grid-cell-empty">—</span>}
              </div>
            ))}
          </div>
        ))}
      </div>
      {rows.isError ? (
        <p className="derived-notice" role="note">
          {errorText(rows.error)}
        </p>
      ) : null}
      {!rows.isPending && !rows.isError && (rows.data?.rows.length ?? 0) === 0 ? (
        <p className="derived-hint">이 범주에는 행이 없습니다.</p>
      ) : null}
    </section>
  );
}
