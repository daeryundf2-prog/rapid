/** WHY: activity rows span several artifact kinds (core/user_activity.py ARTIFACT_ACTION_MAP), its own pane. */

import { useQuery } from "@tanstack/react-query";
import { useId } from "react";
import { ReadOnlyGrid } from "../../components/ReadOnlyGrid";
import { WaitPanel } from "../../components/WaitPanel";
import { useRoute, useTimezone } from "../../state/hooks";
import {
  directInferredChipText,
  USER_ACTIVITY_COLUMNS,
  userCellTooltip,
} from "../grid/columns/userActivityColumns";
import { errorText } from "../viewer/useAsync";
import { ErrorState } from "../views/ViewState";
import { fetchUserActivityRows, fetchUserActivitySummary, userActivitySummaryKey } from "./api";
import { EmptyRowsNote, PagedRowsNote, UnreadableOutputsNote, usePagedRows } from "./pagedRows";
import "../derived/derived.css";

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

  const paged = usePagedRows(
    ["user-activity-rows", runId, category ?? ""],
    Boolean(runId),
    (offset, signal) => fetchUserActivityRows(runId, { action: category, offset }, signal),
  );
  const { query: rows, rows: rowList } = paged;

  if (!runId) return null;

  const categories = summary.data?.categories ?? [];
  // WHY: with an unread output, a category without rows may still have evidence.
  const incomplete = Boolean(summary.data?.unreadable_outputs?.length);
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
              {incomplete && item.count === 0 ? (
                <span className="derived-tab-count">확인 못 함</span>
              ) : (
                <>
                  <span className="derived-tab-count">{item.count.toLocaleString("ko-KR")}</span>
                  {" · "}
                  {directInferredChipText(item.direct_count, item.inferred_count, item.unknown_count)}
                </>
              )}
            </button>
          ))}
        </nav>
      </div>
      {errorMessages.length > 0 ? (
        <ErrorState
          banner
          testId="user-activity-error"
          message={[...new Set(errorMessages)].join(" · ")}
          onRetry={retryErrors}
        />
      ) : null}
      <ReadOnlyGrid
        aria-label="사용자 행위 표"
        testId="user-activity-grid"
        columns={USER_ACTIVITY_COLUMNS}
        rows={rowList}
        timezone={timezone}
        total={paged.total}
        rowKey={(row) => `${row.time}:${row.user}:${row.action}:${row.target}:${row.basis}`}
        cellText={(col, row) => col.text(row, timezone)}
        cellTitle={(col, row) => (col.id === "user" ? userCellTooltip(row) : col.text(row, timezone))}
        busy={rows.isFetching}
      >
        {rows.isPending ? (
          <WaitPanel
            className="derived-hint"
            testId="user-activity-loading"
            label="사용자 행위를 불러오는 중…"
          />
        ) : null}
        <EmptyRowsNote paged={paged} text="이 범주에는 행이 없습니다." />
        <UnreadableOutputsNote paged={paged} />
        <PagedRowsNote paged={paged} />
      </ReadOnlyGrid>
    </section>
  );
}
