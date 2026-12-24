// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like DerivedPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
/** WHY: activity rows span several artifact kinds (core/user_activity.py ARTIFACT_ACTION_MAP), its own pane. */

import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useId, useRef } from "react";
import { ApiError } from "../../api/client";
import { useRoute, useTimezone } from "../../state/hooks";
import { observeScrollRect } from "../derived/virtualRect";
import {
  directInferredChipText,
  USER_ACTIVITY_COLUMNS,
  userCellTooltip,
} from "../grid/columns/userActivityColumns";
import { ErrorState } from "../views/ViewState";
import { fetchUserActivityRows, fetchUserActivitySummary, userActivitySummaryKey } from "./api";
import { EmptyRowsNote, PagedRowsNote, UnreadableOutputsNote, usePagedRows } from "./pagedRows";
import "../derived/derived.css";

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : "사용자 행위를 불러오지 못했습니다";
}

const ROW_HEIGHT = 28;
const GRID_TEMPLATE = USER_ACTIVITY_COLUMNS.map(() => "1fr").join(" ");

export function UserActivityPane() {
  const { route, navigate } = useRoute();
  const runId = route.runId ?? "";
  const category = typeof route.kind === "string" ? route.kind : undefined;
  const headingId = useId();
  const { timezone } = useTimezone();
  const scrollRef = useRef<HTMLDivElement>(null);

  const summary = useQuery({
    queryKey: userActivitySummaryKey(runId),
    queryFn: ({ signal }) => fetchUserActivitySummary(runId, signal),
    enabled: Boolean(runId),
    retry: false,
  });

  const paged = usePagedRows(
    ["user-activity-rows", runId, category ?? ""],
    Boolean(runId),
    (offset, signal) => fetchUserActivityRows(runId, { action: category, offset }, signal),
  );
  const { query: rows, rows: rowList } = paged;
  const virtualizer = useVirtualizer({
    count: rowList.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 10,
    observeElementRect: observeScrollRect,
    initialRect: { width: 1000, height: 600 },
  });
  const virtualItems = virtualizer.getVirtualItems();

  if (!runId) return null;

  const categories = summary.data?.categories ?? [];
  const activeCategory = categories.find((item) => item.id === category);
  const errorMessages = [
    summary.isError ? errorText(summary.error) : null,
    rows.isError ? errorText(rows.error) : null,
  ].filter((msg): msg is string => Boolean(msg));
  const retryErrors = () => {
    if (summary.isError) void summary.refetch();
    if (rows.isError) void rows.refetch();
  };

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
      {errorMessages.length > 0 ? (
        <div className="derived-error-banner" data-testid="user-activity-error">
          <ErrorState message={errorMessages.join(" · ")} onRetry={retryErrors} />
        </div>
      ) : null}
      <div ref={scrollRef} className="derived-grid-wrap">
        <div
          role="table"
          className="derived-grid"
          aria-label="사용자 행위 표"
          aria-rowcount={paged.total + 1}
          aria-colcount={USER_ACTIVITY_COLUMNS.length}
          aria-busy={rows.isFetching}
          data-testid="user-activity-grid"
          style={{ gridTemplateColumns: GRID_TEMPLATE }}
        >
          <div role="row" aria-rowindex={1} className="derived-row derived-row-head">
            {USER_ACTIVITY_COLUMNS.map((col) => (
              <div key={col.id} role="columnheader" className="derived-cell derived-head-cell">
                {col.header}
              </div>
            ))}
          </div>
          <div role="rowgroup" className="derived-grid-body" style={{ height: virtualizer.getTotalSize() }}>
            {virtualItems.map((item) => {
              const row = rowList[item.index];
              if (!row) return null;
              return (
                <div
                  key={`${row.time}:${row.user}:${row.action}:${row.target}:${row.basis}:${item.index}`}
                  role="row"
                  aria-rowindex={item.index + 2}
                  className="derived-row derived-row-virtual"
                  style={{
                    gridTemplateColumns: GRID_TEMPLATE,
                    height: item.size,
                    transform: `translateY(${item.start}px)`,
                  }}
                >
                  {USER_ACTIVITY_COLUMNS.map((col) => (
                    <div
                      key={col.id}
                      role="cell"
                      className={`derived-cell${col.mono ? " derived-mono" : ""}`}
                      title={col.id === "user" ? userCellTooltip(row) : col.text(row, timezone)}
                    >
                      {col.text(row, timezone) || <span className="grid-cell-empty">—</span>}
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
        </div>
        {rows.isPending ? (
          <p className="derived-hint" aria-busy="true" data-testid="user-activity-loading">
            사용자 행위를 불러오는 중…
          </p>
        ) : null}
        <EmptyRowsNote paged={paged} text="이 범주에는 행이 없습니다." />
        <UnreadableOutputsNote paged={paged} />
        <PagedRowsNote paged={paged} />
      </div>
    </section>
  );
}
