export type FieldFormat =
  | "text"
  | "time"
  | "eventLevel"
  | "detectionSeverity"
  | "logonType"
  | "recycleBody"
  | "sid"
  | "bytes"
  | "number"
  | "mono"
  | "url"
  | "path"
  | "hex";

export interface FieldDef {
  /** details key, or aliases of one fact: the first present one is shown, the others are suppressed. */
  key: string | readonly string[];
  label: string;
  format?: FieldFormat;
  /** Time fields: the kind chip (timestamp kind token, e.g. "event", "run", "last-written"). */
  timeKind?: string;
  /**
   * A value derived from the record when no key is present (EventData names, nested objects).
   * The returned `from` names where it came from (shown in the tooltip, "event_data.TargetLogonId").
   */
  derive?: (fields: Record<string, unknown>) => { value: unknown; from: string } | null;
  /**
   * The field is expected on this record (e.g. 로그온 ID on a 4624): when absent it is still
   * listed, reading "레코드에 없음", so the absence is visible rather than silent.
   */
  expectWhen?: (fields: Record<string, unknown>) => boolean;
}

export interface FieldSheet {
  id: string;
  /** Family name shown above the 핵심 section ("이벤트 로그"). */
  label: string;
  /** Artifact types (exact) this sheet covers. */
  types?: readonly string[];
  /** Type prefixes / suffixes (e.g. "browser-", "-string-candidate"). */
  prefixes?: readonly string[];
  suffixes?: readonly string[];
  /** Artifact kinds (grid `ref.kind`) whose rows use this sheet when the type matches no sheet. */
  kinds?: readonly string[];
  core: readonly FieldDef[];
  /** A name/value map shown as a table under 핵심, always visible (EVTX EventData, registry values). */
  table?: { key: readonly string[]; label: string };
  /** Keys that identify the record for citations, first present wins (EventRecordID, key path …). */
  recordId?: readonly string[];
}

export const t = (
  key: FieldDef["key"],
  label: string,
  timeKind: string,
  derive?: FieldDef["derive"],
): FieldDef => ({
  key,
  label,
  format: "time",
  timeKind,
  ...(derive ? { derive } : {}),
});
