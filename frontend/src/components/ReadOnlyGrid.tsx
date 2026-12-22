// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like DerivedPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
import { useVirtualizer } from "@tanstack/react-virtual";
import { type ReactNode, useRef } from "react";
import { observeScrollRect } from "../features/derived/virtualRect";

const ROW_HEIGHT = 28;

/** Virtualised read-only table of the 사용자 행위 and 설치 프로그램 panes (derived.css classes). */
export function ReadOnlyGrid<Row, Column extends { id: string; header: string; mono?: boolean }>({
  "aria-label": label,
  testId,
  columns,
  rows,
  rowKey,
  cellText,
  cellTitle = cellText,
  busy,
  children,
}: {
  "aria-label": string;
  testId: string;
  columns: readonly Column[];
  rows: readonly Row[];
  rowKey: (row: Row) => string;
  cellText: (column: Column, row: Row) => string;
  cellTitle?: (column: Column, row: Row) => string;
  busy: boolean;
  /** Loading / empty line under the rows. */
  children?: ReactNode;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 10,
    observeElementRect: observeScrollRect,
    initialRect: { width: 1000, height: 600 },
  });
  const gridTemplateColumns = columns.map(() => "1fr").join(" ");
  return (
    <div ref={scrollRef} className="derived-grid-wrap">
      <div
        role="table"
        className="derived-grid"
        aria-label={label}
        aria-rowcount={rows.length + 1}
        aria-colcount={columns.length}
        aria-busy={busy}
        data-testid={testId}
        style={{ gridTemplateColumns }}
      >
        <div role="row" aria-rowindex={1} className="derived-row derived-row-head">
          {columns.map((col) => (
            <div key={col.id} role="columnheader" className="derived-cell derived-head-cell">
              {col.header}
            </div>
          ))}
        </div>
        <div role="rowgroup" className="derived-grid-body" style={{ height: virtualizer.getTotalSize() }}>
          {virtualizer.getVirtualItems().map((item) => {
            const row = rows[item.index];
            if (!row) return null;
            return (
              <div
                key={`${rowKey(row)}:${item.index}`}
                role="row"
                aria-rowindex={item.index + 2}
                className="derived-row derived-row-virtual"
                style={{
                  gridTemplateColumns,
                  height: item.size,
                  transform: `translateY(${item.start}px)`,
                }}
              >
                {columns.map((col) => (
                  <div
                    key={col.id}
                    role="cell"
                    className={`derived-cell${col.mono ? " derived-mono" : ""}`}
                    title={cellTitle(col, row)}
                  >
                    {cellText(col, row) || <span className="grid-cell-empty">—</span>}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      </div>
      {children}
    </div>
  );
}
