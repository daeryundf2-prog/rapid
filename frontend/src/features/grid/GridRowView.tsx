// biome-ignore-all lint/a11y/useSemanticElements: virtualized ARIA grid; rows are positioned divs, not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex; only the focused row is focusable by design

import { memo } from "react";
import { VerdictShape } from "../../components/VerdictGlyph";
import { ZoneTime } from "../../components/ZoneTime";
import type { GridRow } from "../../contracts/collection";
import { Icon } from "../../icons";
import { rowMark } from "./columns/common";
import { SELECT_COL_WIDTH } from "./gridMetrics";
import { displayText } from "./gridUtils";
import type { ColumnSpec } from "./types";

interface RowViewProps {
  row: GridRow | undefined;
  index: number;
  top: number;
  height: number;
  selected: boolean;
  focused: boolean;
  specs: ColumnSpec[];
  widths: number[];
  /** Sticky `left` offset per visible column (undefined = scrolls). */
  lefts: (number | undefined)[];
  onMenuButton: (index: number, target: HTMLElement) => void;
  /** The row menu is open for this row (trigger aria-expanded). */
  menuOpen: boolean;
  /** Id of the row menu element (trigger aria-controls). */
  menuId: string;
  onToggle: (index: number, checked: boolean) => void;
  resting?: boolean;
  /** aria-rowindex of data row 0 (2, or 3 under the column filter row). */
  ariaRowOffset: number;
  /** Display-zone name the time headers carry ("KST"): `zoneInHeader` cells leave it out. */
  headerZone: string;
}

export const RowView = memo(function RowView(props: RowViewProps) {
  const { row, index, top, height, selected, focused, specs, widths, lefts, headerZone: zone } = props;
  const style = { transform: `translateY(${top}px)`, height };
  if (!row) {
    return (
      <div
        role="row"
        aria-rowindex={index + props.ariaRowOffset}
        aria-busy="true"
        className="grid-row grid-row-loading"
        style={style}
      >
        <div role="gridcell" className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }} />
        {specs.map((spec, i) => (
          <div
            key={spec.id}
            role="gridcell"
            className={`grid-cell${lefts[i] !== undefined ? " grid-cell-first" : ""}`}
            style={{ width: widths[i], left: lefts[i] }}
          >
            <span className="grid-skeleton" aria-hidden="true" />
          </div>
        ))}
      </div>
    );
  }
  const mark = rowMark(row);
  return (
    <div
      role="row"
      aria-rowindex={index + props.ariaRowOffset}
      aria-selected={selected}
      tabIndex={focused ? 0 : -1}
      data-index={index}
      data-row-key={row.rowKey}
      data-mark={mark?.id}
      aria-description={mark ? `검토 표시: ${mark.label}` : undefined}
      className={`grid-row${selected ? " is-selected" : ""}${focused && !props.resting ? " is-focused" : ""}`}
      style={style}
    >
      <div role="gridcell" className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }}>
        <input
          type="checkbox"
          tabIndex={-1}
          aria-label={`${row.title || "행"} 선택`}
          checked={selected}
          onChange={(event) => props.onToggle(index, event.target.checked)}
          onClick={(event) => {
            event.stopPropagation();
            // WHY: the box is an input: focus on it would keep the verdict keys from the ticked rows.
            event.currentTarget.closest<HTMLElement>('[role="row"]')?.focus({ preventScroll: true });
          }}
        />
        {/* Fixed verdict slot (F2): same place on every row, empty when unmarked; the row's
            aria-description names the verdict, so the shape itself is hidden from AT. */}
        <span className="grid-verdict" aria-hidden="true" title={mark?.label}>
          {mark ? <VerdictShape status={mark.id} /> : null}
        </span>
        <button
          type="button"
          tabIndex={-1}
          className="grid-rowmenu-btn"
          aria-label="행 메뉴"
          aria-haspopup="menu"
          aria-expanded={props.menuOpen}
          aria-controls={props.menuOpen ? props.menuId : undefined}
          onClick={(event) => {
            event.stopPropagation();
            props.onMenuButton(index, event.currentTarget);
          }}
        >
          <Icon name="more" />
        </button>
      </div>
      {specs.map((spec, i) => {
        const text = displayText(spec, row);
        return (
          <div
            key={spec.id}
            role="gridcell"
            data-col={spec.id}
            className={`grid-cell${lefts[i] !== undefined ? " grid-cell-first" : ""}${spec.mono ? " is-mono" : ""}${spec.align === "right" ? " is-right" : ""}`}
            style={{ width: widths[i], left: lefts[i] }}
            title={spec.tooltip ? spec.tooltip(row) : text}
          >
            {spec.render ? (
              spec.render(row)
            ) : text ? (
              <span className="grid-cell-text">
                {/* A time column's header names the zone: the eye skips it, copy keeps it. */}
                {spec.zoneInHeader ? <ZoneTime text={text} zone={zone} /> : text}
              </span>
            ) : (
              // Empty value: a muted dash, never a blank cell (visual-polish B2 #2).
              <span className="grid-cell-empty" aria-hidden="true">
                —
              </span>
            )}
          </div>
        );
      })}
    </div>
  );
});

/** Skeleton rows while the first page loads (review #11). */
const SKELETON_ROWS = [1, 2, 3, 4, 5, 6, 7, 8];

export function GridSkeletonRows({
  specs,
  widths,
  rowHeight,
}: {
  specs: ColumnSpec[];
  widths: number[];
  rowHeight: number;
}) {
  return (
    <div className="grid-skeleton-rows" data-testid="grid-loading" aria-hidden="true">
      {SKELETON_ROWS.map((n) => (
        <div key={n} className="grid-skeleton-row" style={{ height: rowHeight }}>
          <span className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }}>
            <span className="grid-skeleton" />
          </span>
          {specs.map((spec, index) => (
            <span className="grid-cell" key={spec.id} style={{ width: widths[index] }}>
              <span className="grid-skeleton" />
            </span>
          ))}
        </div>
      ))}
    </div>
  );
}
