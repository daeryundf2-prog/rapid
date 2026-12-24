// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like UserActivityPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
// WHY: registry install-state artifact rows joined with execution traces (core/installed_programs.py), its own pane.
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useId, useRef, useState } from "react";
import { ApiError } from "../../api/client";
import { useRoute, useTimezone } from "../../state/hooks";
import { observeScrollRect } from "../derived/virtualRect";
import { InstalledProgramsSystemToggle } from "../grid/columns/InstalledProgramsSystemToggle";
import { INSTALLED_PROGRAMS_COLUMNS } from "../grid/columns/installedProgramsColumns";
import {
  EmptyRowsNote,
  PagedRowsNote,
  UnreadableOutputsNote,
  usePagedRows,
} from "../user-activity/pagedRows";
import { ErrorState } from "../views/ViewState";
import {
  fetchInstalledProgramsRows,
  fetchInstalledProgramsSummary,
  installedProgramsSummaryKey,
} from "./api";
import "../derived/derived.css";

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : "설치 프로그램을 불러오지 못했습니다";
}

const ROW_HEIGHT = 28;
const GRID_TEMPLATE = INSTALLED_PROGRAMS_COLUMNS.map(() => "1fr").join(" ");

export function InstalledProgramsPane() {
  const { route } = useRoute();
  const runId = route.runId ?? "";
  const headingId = useId();
  const { timezone } = useTimezone();
  const [includeSystem, setIncludeSystem] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const summary = useQuery({
    queryKey: installedProgramsSummaryKey(runId, includeSystem),
    queryFn: ({ signal }) => fetchInstalledProgramsSummary(runId, includeSystem, signal),
    enabled: Boolean(runId),
    retry: false,
  });

  const paged = usePagedRows(
    ["installed-programs-rows", runId, includeSystem],
    Boolean(runId),
    (offset, signal) => fetchInstalledProgramsRows(runId, { includeSystem, offset }, signal),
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

  const hiddenCount = summary.data?.hidden_system_component_count ?? 0;
  const errorMessages = [
    summary.isError ? errorText(summary.error) : null,
    rows.isError ? errorText(rows.error) : null,
  ].filter((msg): msg is string => Boolean(msg));
  const retryErrors = () => {
    if (summary.isError) void summary.refetch();
    if (rows.isError) void rows.refetch();
  };

  return (
    <section className="derived-pane" aria-labelledby={headingId} data-testid="installed-programs-pane">
      <div className="derived-head">
        <h2 id={headingId} className="derived-title">
          설치 프로그램
        </h2>
      </div>
      {errorMessages.length > 0 ? (
        <div className="derived-error-banner" data-testid="installed-programs-error">
          <ErrorState message={errorMessages.join(" · ")} onRetry={retryErrors} />
        </div>
      ) : null}
      <InstalledProgramsSystemToggle
        hiddenCount={hiddenCount}
        isHidden={!includeSystem}
        onToggle={() => setIncludeSystem((value) => !value)}
      />
      <div ref={scrollRef} className="derived-grid-wrap">
        <div
          role="table"
          className="derived-grid"
          aria-label="설치 프로그램 표"
          aria-rowcount={paged.total + 1}
          aria-colcount={INSTALLED_PROGRAMS_COLUMNS.length}
          aria-busy={rows.isFetching}
          data-testid="installed-programs-grid"
          style={{ gridTemplateColumns: GRID_TEMPLATE }}
        >
          <div role="row" aria-rowindex={1} className="derived-row derived-row-head">
            {INSTALLED_PROGRAMS_COLUMNS.map((col) => (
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
                  key={`${row.name}:${row.publisher}:${row.match_basis}:${item.index}`}
                  role="row"
                  aria-rowindex={item.index + 2}
                  className="derived-row derived-row-virtual"
                  style={{
                    gridTemplateColumns: GRID_TEMPLATE,
                    height: item.size,
                    transform: `translateY(${item.start}px)`,
                  }}
                >
                  {INSTALLED_PROGRAMS_COLUMNS.map((col) => (
                    <div
                      key={col.id}
                      role="cell"
                      className={`derived-cell${col.mono ? " derived-mono" : ""}`}
                      title={col.text(row, timezone)}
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
          <p className="derived-hint" aria-busy="true" data-testid="installed-programs-loading">
            설치 프로그램을 불러오는 중…
          </p>
        ) : null}
        <EmptyRowsNote paged={paged} text="이 처리 작업에는 설치 프로그램 증거 행이 없습니다." />
        <UnreadableOutputsNote paged={paged} />
        <PagedRowsNote paged={paged} />
      </div>
    </section>
  );
}
