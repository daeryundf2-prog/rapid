// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like UserActivityPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
// WHY: registry install-state artifact rows joined with execution traces (core/installed_programs.py), its own pane.
import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { ApiError } from "../../api/client";
import { useRoute, useTimezone } from "../../state/hooks";
import { InstalledProgramsSystemToggle } from "../grid/columns/InstalledProgramsSystemToggle";
import { INSTALLED_PROGRAMS_COLUMNS } from "../grid/columns/installedProgramsColumns";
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

  const rows = useQuery({
    queryKey: ["installed-programs-rows", runId, includeSystem],
    queryFn: ({ signal }) => fetchInstalledProgramsRows(runId, { includeSystem }, signal),
    enabled: Boolean(runId),
    retry: false,
  });

  if (!runId) return null;

  const hiddenCount = summary.data?.hidden_system_component_count ?? 0;

  return (
    <section className="derived-pane" aria-labelledby={headingId} data-testid="installed-programs-pane">
      <div className="derived-head">
        <h2 id={headingId} className="derived-title">
          설치 프로그램
        </h2>
      </div>
      {summary.isError ? (
        <p className="derived-notice" role="note">
          {errorText(summary.error)}
        </p>
      ) : null}
      <InstalledProgramsSystemToggle
        hiddenCount={hiddenCount}
        isHidden={!includeSystem}
        onToggle={() => setIncludeSystem((value) => !value)}
      />
      <div
        role="grid"
        className="derived-grid"
        aria-label="설치 프로그램 표"
        data-testid="installed-programs-grid"
        style={{ gridTemplateColumns: INSTALLED_PROGRAMS_COLUMNS.map(() => "1fr").join(" ") }}
      >
        <div role="row" className="derived-row derived-row-head">
          {INSTALLED_PROGRAMS_COLUMNS.map((col) => (
            <div key={col.id} role="columnheader" className="derived-cell derived-head-cell">
              {col.header}
            </div>
          ))}
        </div>
        {(rows.data?.rows ?? []).map((row) => (
          <div key={`${row.name}:${row.publisher}:${row.match_basis}`} role="row" className="derived-row">
            {INSTALLED_PROGRAMS_COLUMNS.map((col) => (
              <div
                key={col.id}
                role="gridcell"
                className={`derived-cell${col.mono ? " derived-mono" : ""}`}
                title={col.text(row, timezone)}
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
        <p className="derived-hint">이 런에는 설치 프로그램 증거 행이 없습니다.</p>
      ) : null}
    </section>
  );
}
