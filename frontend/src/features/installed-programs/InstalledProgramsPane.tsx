// WHY: registry install-state artifact rows joined with execution traces (core/installed_programs.py), its own pane.
import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { ReadOnlyGrid } from "../../components/ReadOnlyGrid";
import { WaitPanel } from "../../components/WaitPanel";
import { useRoute, useTimezone } from "../../state/hooks";
import { InstalledProgramsSystemToggle } from "../grid/columns/InstalledProgramsSystemToggle";
import { INSTALLED_PROGRAMS_COLUMNS } from "../grid/columns/installedProgramsColumns";
import {
  EmptyRowsNote,
  PagedRowsNote,
  UnreadableOutputsNote,
  usePagedRows,
} from "../user-activity/pagedRows";
import { errorText } from "../viewer/useAsync";
import { ErrorState } from "../views/ViewState";
import {
  fetchInstalledProgramsRows,
  fetchInstalledProgramsSummary,
  installedProgramsSummaryKey,
} from "./api";
import "../derived/derived.css";

export function InstalledProgramsPane() {
  const { route } = useRoute();
  const runId = route.runId ?? "";
  const headingId = useId();
  const { timezone } = useTimezone();
  const [includeSystem, setIncludeSystem] = useState(false);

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
        <ErrorState
          banner
          testId="installed-programs-error"
          message={[...new Set(errorMessages)].join(" · ")}
          onRetry={retryErrors}
        />
      ) : null}
      <InstalledProgramsSystemToggle
        hiddenCount={hiddenCount}
        isHidden={!includeSystem}
        onToggle={() => setIncludeSystem((value) => !value)}
      />
      <ReadOnlyGrid
        aria-label="설치 프로그램 표"
        testId="installed-programs-grid"
        columns={INSTALLED_PROGRAMS_COLUMNS}
        rows={rowList}
        timezone={timezone}
        total={paged.total}
        rowKey={(row) => `${row.name}:${row.publisher}:${row.match_basis}`}
        cellText={(col, row) => col.text(row, timezone)}
        busy={rows.isFetching}
      >
        {rows.isPending ? (
          <WaitPanel
            className="derived-hint"
            testId="installed-programs-loading"
            label="설치 프로그램을 불러오는 중…"
          />
        ) : null}
        <EmptyRowsNote paged={paged} text="이 처리 작업에는 설치 프로그램 증거 행이 없습니다." />
        <UnreadableOutputsNote paged={paged} />
        <PagedRowsNote paged={paged} />
      </ReadOnlyGrid>
    </section>
  );
}
