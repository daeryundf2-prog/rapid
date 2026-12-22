/** The artifacts collection: row mapping, column layouts per kind / type family, width priorities. */

export { artifactsCollection } from "./collection";
export { type KindColumnDef, kindColumn, SORT_LIST_REASON } from "./kindColumn";
export { KIND_COLUMNS, MESSENGER_DIRECTION_KO } from "./kindTables";
export {
  ARTIFACT_PRIORITY,
  artifactColumnsForKind,
  artifactWidthPriority,
  defaultFieldHeaders,
  EVENT_MESSAGE_KEYS,
  isMixedGrid,
  MIXED_PRIORITY,
  messageSortHint,
} from "./layouts";
export { registryCellDetail } from "./registryCells";
export { artifactRowTime, TIME_KEYS } from "./rowTime";
export {
  artifactColumnTypes,
  artifactTypeFamily,
  resolveArtifactFamily,
  TYPE_FAMILY_COLUMNS,
} from "./typeFamilies";
