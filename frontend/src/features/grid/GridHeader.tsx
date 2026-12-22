// biome-ignore-all lint/a11y/useSemanticElements: virtualized ARIA grid; rows are positioned divs, not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex; only the focused row is focusable by design

import type { Dispatch, SetStateAction } from "react";
import { DisabledReason } from "../../a11y/primitives";
import { Icon } from "../../icons";
import { type ColumnSizingState, HEADER_HEIGHT, SELECT_COL_WIDTH } from "./gridMetrics";
import type { headerSorting } from "./headerSort";
import type { useGridTable } from "./useGridTable";

type GridTable = ReturnType<typeof useGridTable>;

interface GridHeaderProps
  extends Pick<GridTable, "visibleColumns" | "specs" | "widths" | "lefts" | "headerNotes">,
    ReturnType<typeof headerSorting> {
  timeHeaderZone: string;
  /** Empty NTFS columns explain which analysis fills them. */
  hintsActive: boolean;
  /** Id prefix of the hidden sort-key hints. */
  hintPrefix: string;
  setColumnSizing: Dispatch<SetStateAction<ColumnSizingState>>;
}

/** The sticky header row: sort buttons, hints and column resizers. */
export function GridHeader({
  visibleColumns,
  specs,
  widths,
  lefts,
  headerNotes,
  sortOf,
  sortReason,
  cycleSort,
  timeHeaderZone,
  hintsActive,
  hintPrefix,
  setColumnSizing,
}: GridHeaderProps) {
  return (
    <div role="row" aria-rowindex={1} className="grid-row grid-header" style={{ height: HEADER_HEIGHT }}>
      <div role="columnheader" className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }}>
        <span className="sr-only">선택과 판정</span>
      </div>
      {visibleColumns.map((column, i) => {
        const spec = specs[i];
        if (!spec) return null;
        const sort = sortOf(spec);
        const reason = sortReason(spec);
        // A time column names the display zone once here; its cells leave it out. A
        // header note says what some cells are (수정 (KST, 사본 시각 포함), F27).
        const note = headerNotes.get(spec.id);
        const header = spec.zoneInHeader
          ? `${spec.header} (${timeHeaderZone}${note ? `, ${note}` : ""})`
          : note
            ? `${spec.header} (${note})`
            : spec.header;
        // An empty column an analysis fills keeps its hint as the tooltip / description;
        // the run button lives in the column note above the table (F27).
        const hint = hintsActive ? spec.emptyHint : undefined;
        const hintId = `${hintPrefix}-empty-${spec.id}`;
        const describedBy =
          [spec.sortHint ? `${hintPrefix}-${spec.id}` : "", hint ? hintId : ""].filter(Boolean).join(" ") ||
          undefined;
        return (
          <div
            key={column.id}
            role="columnheader"
            aria-sort={sort}
            aria-label={hint ? header : undefined}
            data-col={column.id}
            className={`grid-cell grid-hcell${lefts[i] !== undefined ? " grid-cell-first" : ""}`}
            style={{ width: widths[i], left: lefts[i] }}
          >
            <DisabledReason reason={reason}>
              <button
                data-testid="data-grid.button.cycle-sort"
                type="button"
                className="grid-sort"
                aria-describedby={describedBy}
                // The full header is always the tooltip (a narrow column truncates it, U-F8).
                title={reason ? undefined : (spec.sortHint ?? hint?.text ?? header)}
                onClick={() => cycleSort(spec)}
              >
                {header}
                <span aria-hidden="true" className="grid-sort-mark">
                  {sort === "ascending" ? (
                    <Icon name="chevron-up" />
                  ) : sort === "descending" ? (
                    <Icon name="chevron-down" />
                  ) : null}
                </span>
              </button>
            </DisabledReason>
            {spec.sortHint ? (
              <span id={`${hintPrefix}-${spec.id}`} hidden>
                {spec.sortHint}
              </span>
            ) : null}
            {hint ? (
              <span id={hintId} hidden>
                {hint.text}
              </span>
            ) : null}
            <div
              aria-hidden="true"
              className="grid-resizer"
              data-testid={`grid-resize-${column.id}`}
              onMouseDown={
                column.getCanResize()
                  ? (e) => {
                      e.stopPropagation();
                      const start = e.clientX;
                      const startSize = widths[i] ?? column.getSize();
                      const min = spec.minWidth ?? 60;
                      const move = (ev: MouseEvent) =>
                        setColumnSizing((prev) => ({
                          ...prev,
                          [column.id]: Math.max(min, startSize + ev.clientX - start),
                        }));
                      const up = () => {
                        document.removeEventListener("mousemove", move);
                        document.removeEventListener("mouseup", up);
                      };
                      document.addEventListener("mousemove", move);
                      document.addEventListener("mouseup", up);
                    }
                  : undefined
              }
            />
          </div>
        );
      })}
    </div>
  );
}
