import { createElement } from "react";
import type { GridRow } from "../../../contracts/collection";
import { currentRun } from "../../../state/slices/runs";
import { useAppStore } from "../../../state/store";
import type { ColumnSpec } from "../types";
import { cellTime, isRecord, timestampIsOfFile } from "./common";

export const COPY_TIME_TITLE = "취득 사본의 시각: 원본 시각 아님";
export const COPY_TIME_MARK = "사본";
export const COPY_ORIGIN = "acquisition-copy";
/** WHY: provenance: a row time that is a copy's in the results of an earlier version, and the evidence's in later ones. */
export const COPY_IN_EARLIER_RESULTS = "copy-unless-recorded";

/**
 * WHY: schema: `source.file_times` of the run summary (`file_times_recorded` of the run) names the version since which a
 * file's time in a row is the one the evidence records; a row with the time of a copy then says so in `<field>_origin`.
 * In results without it every such time is that of the copy.
 */
export function recordsFileTimes(run: { file_times_recorded?: boolean } | null | undefined): boolean {
  return run?.file_times_recorded === true;
}

export function fileTimeKey(details: Record<string, unknown>, key: string, declared = false): string | null {
  if (key === "source_file_mtime" || declared || details[`${key}_origin`]) return key;
  if (key !== "timestamp" && (key !== "modified_at" || details.modified_at !== details.timestamp))
    return null;
  return timestampIsOfFile(details) ? "timestamp" : null;
}

export function isCopyTimeField(details: Record<string, unknown>, key: string): boolean {
  const origin = details[`${key}_origin`];
  if (typeof origin === "string" && origin) return origin === COPY_ORIGIN;
  return !recordsFileTimes(currentRun(useAppStore.getState()));
}

export function isCopyTime(row: { fields: Record<string, unknown> }): boolean {
  const origin = row.fields.modifiedOrigin;
  if (origin === COPY_IN_EARLIER_RESULTS) return !recordsFileTimes(currentRun(useAppStore.getState()));
  return origin === COPY_ORIGIN;
}

export function copyTimeNote(copies: number, shown: number): string | null {
  if (copies === 0) return null;
  return copies === shown ? "모두 사본 시각" : "사본 시각 포함";
}

/**
 * WHY: provenance: the time of a copied file is not one the evidence records; cell, heading and CSV must all say so, row by
 * row, because one list can hold files of an image and of a copied folder. `keyOf`: the field the cell shows.
 */
export function withFileTime(column: ColumnSpec, keyOf: (row: GridRow) => string | null): ColumnSpec {
  const copied = (row: GridRow) => {
    const key = keyOf(row);
    return key !== null && isCopyTimeField(isRecord(row.fields.details) ? row.fields.details : {}, key);
  };
  return {
    ...column,
    headerNote: (rows) =>
      copyTimeNote(rows.filter(copied).length, rows.filter((row) => keyOf(row) !== null).length),
    tooltip: (row) => {
      const text = column.tooltip?.(row) ?? column.format?.(row) ?? "";
      return copied(row) ? `${text} · ${COPY_TIME_TITLE}` : text;
    },
    exportFormat: (row) => {
      const text = column.exportFormat?.(row) ?? column.format?.(row) ?? "";
      return text && copied(row) ? `${text} (${COPY_TIME_MARK})` : text;
    },
    render: (row) => {
      const cell =
        column.render?.(row) ??
        createElement("span", { className: "grid-cell-text" }, cellTime(column.format?.(row) ?? ""));
      if (!copied(row)) return cell;
      return createElement(
        "span",
        { className: "ts-cell grid-cell-copytime", title: COPY_TIME_TITLE },
        cell,
        createElement("span", { className: "grid-copy-mark" }, COPY_TIME_MARK),
      );
    },
  };
}
