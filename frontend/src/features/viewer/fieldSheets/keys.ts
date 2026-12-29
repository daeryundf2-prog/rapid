/**
 * Governance / validation keys (tool self-assessment, not evidence): folded at the bottom as
 * "내부 검증 정보(증거 아님)".
 */
const GOVERNANCE_PATTERN =
  /(^|_)(commercial|validation|validations|blockers|readiness|grade|court_report|accuracy_gates|forensic_review|native_capabilities|uplift)(_|$)|_plan(_hash)?$|_plans?_|_manifest(_hash)?$|_review_profile(_hash)?$|_citation_profile(_hash)?$|_integrity_profile$|_depth_manifest|^recommended_validation|^artifact_record_contract$|_ready$|^ready_for_|_assessment$|^required_before_report$|^next_validation_step$/;

export function isGovernanceKey(key: string): boolean {
  return GOVERNANCE_PATTERN.test(key);
}

/** Provenance: where the record came from and how it was decoded. */
const PROVENANCE_PATTERN =
  /^(source_path|path|source_index|source_record_id|source_row_id|source_table|source_size|source_offset|source_length|source_locator|source_viewer_locator|source_format|source_files|source_hashes|source_hashes_by_file|record_offset|record_size|record_length|chunk_offset|cell_offset|hbin_offset|offset|length|end_offset|evtx_record_offset|evtx_record_size|evtx_record_sha256|evtx_chunk_index|entry_hint|relative_path|hashes|sha256|sha1|md5|row_hash|parser|parser_version|parser_confidence|confidence|coverage_status|evidence_strength|reportability|row_kind|kind|supported|pointer|recoverySourceId|deletionState|sourceOffset|recoveryInfo|recovery|sourceRecord|timestamp_source|timestamp_status|timestamp_timezone|timestamp_kind|timestamp_label|user_name_source|executable_hint_source|referenced_path_source|time_origin|modified_at_origin|source_file_mtime|source_file_ctime|source_file_atime|raw_preview|header_hex|record_projection|caution_labels|risk_flags|risk_score|scan_status|parser_error)$|_parse_status$|_decode_status$|_status_counts$|_truncated$|^truncated$|_100ns$|_filetime$|_filetimes$|_raw$|^evtx_.*_status$|^native_.*_status$/;

export function isProvenanceKey(key: string): boolean {
  return PROVENANCE_PATTERN.test(key);
}

/**
 * Keys outside a sheet that hold a file-system time: shown as a time (display zone and UTC named,
 * kind chip), never as the raw UTC ISO text beside a grid that reads KST (메이린 review ⑤).
 */
export const LOOSE_TIME_KINDS: Record<string, string> = {
  source_file_mtime: "modified",
  source_file_copy_mtime: "modified",
};

/** Grid-derived fields the record view never lists (internal or shown elsewhere). */
export const HIDDEN_KEYS = new Set([
  "highlight",
  "note",
  "includeInReport",
  "details",
  "artifact_record",
  "isDirectory",
  "targetType",
  "event_tags_parsed",
  "fileDeleted",
  "contentState",
  "markVersion",
  "modifiedOrigin",
  "namedMail",
  "source_file_mtime_origin",
  "source_file_mtime_timezone",
  "timestamp_origin",
]);

/** Provenance display order: path · locator/offsets · hashes · parser · decode state. */
const PROVENANCE_ORDER = [
  "source_path",
  "path",
  "relative_path",
  "entry_hint",
  "source_locator",
  "source_viewer_locator",
  "source_table",
  "source_row_id",
  "source_record_id",
  "source_index",
  "sourceRecord",
  "evtx_chunk_index",
  "evtx_record_offset",
  "evtx_record_size",
  "record_offset",
  "record_size",
  "source_offset",
  "cell_offset",
  "hbin_offset",
  "offset",
  "length",
  "source_size",
  "source_hashes",
  "sha256",
  "sha1",
  "md5",
  "evtx_record_sha256",
  "source_format",
  "parser",
  "parser_version",
  "coverage_status",
];

export function provenanceRank(key: string): number {
  const index = PROVENANCE_ORDER.indexOf(key);
  if (index >= 0) return index;
  if (/_truncated$|^truncated$/.test(key)) return PROVENANCE_ORDER.length + 1;
  if (/_status$/.test(key)) return PROVENANCE_ORDER.length + 2;
  return PROVENANCE_ORDER.length + 3;
}
