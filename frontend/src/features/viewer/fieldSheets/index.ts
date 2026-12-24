/**
 * WHY: The field sheet orders evidence by artifact family and groups aliases from the parser
 * schemas (`docs/rapidtriage-output-schemas.md`) so the same fact is shown once. Unmapped fields
 * stay available; source path, container hashes, record time and uncertainty remain visible.
 * Internal validation fields are explicitly separate from evidence.
 */

export { FIELD_SHEETS, sheetForType } from "./catalog";
export { EVENT_DATA_KEYS, eventDataOf, isRecord } from "./fieldValues";
export { fieldLabel, humanizeKey } from "./keyLabels";
export { isGovernanceKey } from "./keys";
export type { FieldSheet } from "./model";
export {
  fieldTimeZone,
  layoutFields,
  type RecordLayout,
  recordIdentifier,
  recordLayout,
  type SheetEntry,
} from "./recordLayout";
