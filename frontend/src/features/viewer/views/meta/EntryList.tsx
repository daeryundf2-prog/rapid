import { Fragment } from "react";
import { DisabledReason } from "../../../../a11y/primitives";
import { Icon } from "../../../../icons";
import { shownValue } from "../../../../state/evidenceView";
import { isScalarish } from "../../../../utils/flatValue";
import { FIELD_LABELS } from "../../../grid/columns/fieldColumns";
import type { SheetEntry } from "../../fieldSheets";
import { makeRecordField, type RecordField } from "../../record";
import { CopyButton } from "./CopyButton";
import { EntryValue } from "./EntryValue";
import { keepFocus, useRestorePendingFocus } from "./pendingFocus";

export interface ColumnToggle {
  keys: string[];
  toggle: (key: string) => void;
  /** details key → header of the kind's default column that already shows it. */
  defaults: Map<string, string>;
}

/** Details keys with scalar values can become grid columns (artifact rows of one kind). */
function promotable(field: RecordField): boolean {
  return field.fromDetails === true && isScalarish(field.raw);
}

/** Copy text of an entry (full value; objects as JSON). */
function entryText(entry: SheetEntry): string {
  return shownValue(entry.raw);
}

/** A key/value list of sheet entries: label (raw key + aliases as tooltip), value, hover copy. */
export function EntryList({
  entries,
  fields,
  artifactType,
  runId,
  columns,
}: {
  entries: SheetEntry[];
  fields: Record<string, unknown>;
  artifactType: string | null | undefined;
  runId: string;
  columns?: ColumnToggle;
}) {
  useRestorePendingFocus();
  return (
    <dl className="viewer-dl">
      {entries.map((entry) => {
        const tooltip = [
          entry.key,
          entry.derived ? "(다른 필드에서 읽음)" : "",
          entry.missing ? "(이 이벤트에 있어야 할 필드: 파서 출력에 없음)" : "",
          entry.aliases.length ? `같은 값: ${entry.aliases.join(", ")}` : "",
        ]
          .filter(Boolean)
          .join(" · ");
        const shown = columns?.keys.includes(entry.key) ?? false;
        const name = FIELD_LABELS[entry.key] ? `${entry.key}(${FIELD_LABELS[entry.key]})` : entry.key;
        const fieldLike: RecordField = makeRecordField(entry.key, entry.raw, entry.fromDetails);
        return (
          <Fragment key={`${entry.label}:${entry.key}`}>
            <dt title={tooltip} data-key={entry.key}>
              {entry.label}
            </dt>
            <dd className="viewer-break meta-field" data-key={entry.key}>
              <span className="meta-field-value">
                <EntryValue entry={entry} fields={fields} artifactType={artifactType} runId={runId} />
              </span>
              <CopyButton text={entryText(entry)} label={entry.label} />
              {columns && entry.fromDetails && columns.defaults.has(entry.key) ? (
                <DisabledReason reason={`기본 열 '${columns.defaults.get(entry.key)}'에 이미 표시됩니다`}>
                  <button
                    type="button"
                    className="icon-btn meta-colbtn"
                    aria-pressed={true}
                    aria-label={`${columns.defaults.get(entry.key)} 열로 표시 중`}
                  >
                    <Icon name="columns" />
                  </button>
                </DisabledReason>
              ) : columns && promotable(fieldLike) ? (
                <button
                  type="button"
                  className="icon-btn meta-colbtn"
                  aria-pressed={shown}
                  aria-label={shown ? `${name} 열에서 제거` : `${name} 열로 표시`}
                  title={shown ? "열에서 제거" : "열로 표시"}
                  data-focus-key={`column:${entry.key}`}
                  onClick={() => {
                    keepFocus(`column:${entry.key}`);
                    columns.toggle(entry.key);
                  }}
                >
                  <Icon name="columns" />
                </button>
              ) : null}
            </dd>
          </Fragment>
        );
      })}
    </dl>
  );
}
