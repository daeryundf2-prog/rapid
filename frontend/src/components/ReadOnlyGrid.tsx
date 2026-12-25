// biome-ignore-all lint/a11y/useSemanticElements: ARIA grid of CSS-grid rows (like DerivedPane), not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex not needed for this read-only summary grid
import { useVirtualizer } from "@tanstack/react-virtual";
import { type ReactNode, useMemo, useRef } from "react";
import { observeScrollRect } from "../features/derived/virtualRect";
import { zoneShort } from "../utils/time";
import { ZoneTime } from "./ZoneTime";

const ROW_HEIGHT = 28;

interface ReadOnlyColumn {
  id: string;
  header: string;
  /** Share of the width, and the least px the column keeps before the table scrolls sideways. */
  width: number;
  minWidth?: number;
  /** A time column: the header names the display zone and the column is as wide as its longest time. */
  zoneInHeader?: boolean;
  mono?: boolean;
}

const MIN_WIDTH = 84;
const CELL_PADDING = 18;
/** Px of one 13px glyph: a digit or Latin letter, a Hangul syllable. */
const NARROW_GLYPH = 7.6;
const WIDE_GLYPH = 13;

/** WHY: "2026-04-24 09:11:00 현지(미확정)" is read whole; a cut mark would leave a time without its zone. */
function timeWidth(texts: readonly string[], zone: string): number {
  const longest = Math.max(
    ...texts.map((text) =>
      [...text.replace(` ${zone}`, "")].reduce(
        (width, glyph) => width + (glyph >= "\u1100" ? WIDE_GLYPH : NARROW_GLYPH),
        0,
      ),
    ),
  );
  return Math.ceil(longest) + CELL_PADDING;
}

export function ReadOnlyGrid<Row, Column extends ReadOnlyColumn>({
  "aria-label": label,
  testId,
  columns,
  rows,
  timezone,
  total = rows.length,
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
  timezone: string;
  total?: number;
  rowKey: (row: Row) => string;
  cellText: (column: Column, row: Row) => string;
  cellTitle?: (column: Column, row: Row) => string;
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
  const zone = zoneShort(timezone, new Date());
  const headers = columns.map((col) => (col.zoneInHeader ? `${col.header} (${zone})` : col.header));
  // biome-ignore lint/correctness/useExhaustiveDependencies: cellText reads only the row and the zone
  const gridTemplateColumns = useMemo(
    () =>
      columns
        .map((col, index) => {
          if (!col.zoneInHeader) return `minmax(${col.minWidth ?? MIN_WIDTH}px, ${col.width}fr)`;
          const texts = [headers[index] ?? "", ...rows.map((row) => cellText(col, row))];
          return `${timeWidth(texts, zone)}px`;
        })
        .join(" "),
    [columns, rows, zone, timezone],
  );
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
          {columns.map((col, index) => (
            <div key={col.id} role="columnheader" className="derived-cell derived-head-cell">
              {headers[index]}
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
                      className={`derived-cell${col.mono ? " derived-mono" : ""}`}
                      title={cellTitle(col, row)}
                    >
                      {!text ? (
                        <span className="grid-cell-empty">—</span>
                      ) : col.zoneInHeader ? (
                        <ZoneTime text={text} zone={zone} />
                      ) : (
                        text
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
