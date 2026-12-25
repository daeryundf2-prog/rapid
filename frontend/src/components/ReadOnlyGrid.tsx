// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like DerivedPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
import { useVirtualizer } from "@tanstack/react-virtual";
import { type ReactNode, useRef } from "react";
import { observeScrollRect } from "../features/derived/virtualRect";
import { MiddlePath } from "./MiddlePath";
import { ZoneTime } from "./ZoneTime";

const ROW_HEIGHT = 28;
const ABSOLUTE_PATH = /^(?:[A-Za-z]:[\\/]|[\\/])/;

export interface ReadOnlyColumn {
  id: string;
  header: string;
  width: number;
  minWidth: number;
  mono?: boolean;
  number?: boolean;
  zoneInHeader?: boolean;
}

export function ReadOnlyGrid<Row, Column extends ReadOnlyColumn>({
  "aria-label": label,
  testId,
  columns,
  rows,
  total = rows.length,
  rowKey,
  cellText,
  cellTitle = cellText,
  zone,
  busy,
  children,
}: {
  "aria-label": string;
  testId: string;
  columns: readonly Column[];
  rows: readonly Row[];
  total?: number;
  rowKey: (row: Row) => string;
  cellText: (column: Column, row: Row) => string;
  cellTitle?: (column: Column, row: Row) => string;
  zone: string;
  busy: boolean;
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
  const gridTemplateColumns = columns.map((col) => `minmax(${col.minWidth}px, ${col.width}fr)`).join(" ");
  return (
    <div ref={scrollRef} className="derived-grid-wrap">
      <div
        role="table"
        className="derived-grid"
        aria-label={label}
        aria-rowcount={total + 1}
        aria-colcount={columns.length}
        aria-busy={busy}
        data-testid={testId}
        style={{ gridTemplateColumns }}
      >
        <div role="row" aria-rowindex={1} className="derived-row derived-row-head">
          {columns.map((col) => (
            <div
              key={col.id}
              role="columnheader"
              className={`derived-cell derived-head-cell${col.number ? " derived-num" : ""}`}
            >
              {col.zoneInHeader ? `${col.header} (${zone})` : col.header}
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
                {columns.map((col) => {
                  const text = cellText(col, row);
                  return (
                    <div
                      key={col.id}
                      role="cell"
                      className={`derived-cell${col.mono ? " derived-mono" : ""}${col.number ? " derived-num" : ""}`}
                      title={cellTitle(col, row)}
                    >
                      {text && col.mono && ABSOLUTE_PATH.test(text) ? (
                        <MiddlePath path={text} whole />
                      ) : text ? (
                        <span className="derived-cell-text">
                          {col.zoneInHeader ? <ZoneTime text={text} zone={zone} /> : text}
                        </span>
                      ) : (
                        <span className="grid-cell-empty">—</span>
                      )}
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
      {children}
    </div>
  );
}
