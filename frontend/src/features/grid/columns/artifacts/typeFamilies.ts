import { flatValue } from "../../../../utils/flatValue";
import {
  type CatalogFamily,
  familyById,
  familyForKind,
  familyForTypes,
  ruleById,
} from "../../../flags/catalog";
import { mismatchDirectionLabel } from "../files";
import type { KindColumnDef } from "./kindColumn";

export const SAM_COLUMNS: KindColumnDef[] = [
  {
    header: "계정",
    keys: ["user_name", "user_name_candidate", "group_name", "group_name_candidate"],
    width: 180,
  },
  {
    header: "RID",
    keys: ["rid", "rid_decimal", "alias_rid_decimal"],
    width: 80,
    number: true,
    tooltip: (d) => {
      const dec = flatValue(d.rid ?? d.rid_decimal ?? d.alias_rid_decimal);
      const hex = flatValue(d.rid_hex || d.alias_rid_hex);
      return [dec, hex ? `(${hex})` : "", flatValue(d.sid)].filter(Boolean).join(" ");
    },
  },
  { header: "마지막 로그온", keys: ["last_logon_at"], width: 190, time: true },
  { header: "로그온 수", keys: ["logon_count"], width: 90, number: true },
  {
    header: "역할",
    keys: ["candidate_role", "account_type_hint", "well_known_account_ko"],
    width: 140,
    presets: [],
  },
  {
    header: "마지막 기록",
    keys: ["key_last_written_at", "last_written_at"],
    width: 190,
    time: true,
    presets: [],
  },
];

/**
 * 파일 시그니처 불일치 전용 열 (rapidtriage/artifacts/windows/filesystem.py:996 의 레코드가 쓰는
 * 키: detected_signature_kind 1010 · expected_extensions · mismatch_direction · source_size 1007 ·
 * risk_flags). `windows-filesystem` 의 한 유형만 쓰므로 kind 기본 열에서는 내리고(아래
 * KIND_COLUMNS), 유형 필터로 이 유형을 볼 때만 보여준다 — 카탈로그에 이 유형의 패밀리가 없어
 * TYPE_FAMILY_COLUMNS 가 산다. 수정(modified_at)은 이 레코드가 쓰지 않는 키라 여기 없다.
 */
export const FILE_SIGNATURE_COLUMNS: KindColumnDef[] = [
  { header: "감지 서명", keys: ["detected_signature_kind"], width: 130 },
  { header: "기대 확장자", keys: ["expected_extensions"], width: 140, list: true },
  // Same `mismatch_direction` as files.json `file_signature` (files 시그니처 column).
  {
    header: "불일치 방향",
    keys: ["mismatch_direction"],
    width: 170,
    display: (value) => (typeof value === "string" ? mismatchDirectionLabel(value) : ""),
    tooltip: (d) => (typeof d.mismatch_direction === "string" ? d.mismatch_direction : ""),
  },
  { header: "크기", keys: ["source_size"], width: 100, bytes: true },
  { header: "위험", keys: ["risk_flags"], width: 220, list: true },
];

/**
 * Column sets of artifact-type families (viewer redesign §7): used when the grid's 유형 filter
 * selects types of one family only (tree nodes such as 다운로드 · USB · SAM 계정 · 예약 작업).
 */
export const TYPE_FAMILY_COLUMNS: Record<string, { types: readonly string[]; columns: KindColumnDef[] }> = {
  "browser-visit": {
    types: ["browser-visit", "browser-history"],
    columns: [
      { header: "URL", keys: ["url"], width: 360 },
      { header: "제목", keys: ["title"], width: 220 },
      { header: "방문 수", keys: ["visit_count"], width: 80, number: true },
      { header: "전환", keys: ["transition_core", "transition"], width: 110 },
    ],
  },
  "browser-download": {
    types: ["browser-download"],
    columns: [
      { header: "URL", keys: ["source_url", "url", "tab_url"], width: 320 },
      { header: "대상 경로", keys: ["target_path", "current_path"], width: 280 },
      { header: "크기", keys: ["total_bytes", "received_bytes"], width: 100, bytes: true },
      { header: "상태", keys: ["state_name", "state"], width: 100 },
    ],
  },
  // WHY: the USB question opens USB devices together with MountedDevices (registry evidence of the same drives); one layout for both reads 제조사·제품·시리얼·연결 시각·드라이브 (usb_vendor·usb_product·usb_serial_number on MountedDevices rows, registry.py) instead of the generic key-path columns.
  usb: {
    types: ["windows-usb-device", "registry-usb", "windows-mounted-device"],
    columns: [
      { header: "장치명", keys: ["friendly_name", "product", "usb_product"], width: 220 },
      { header: "제조사", keys: ["vendor", "usb_vendor"], width: 120 },
      { header: "제품", keys: ["product", "usb_product"], width: 160 },
      { header: "시리얼", keys: ["serial_number", "usb_serial_number"], width: 180, mono: true },
      { header: "최초 설치", keys: ["first_install_at"], width: 190, time: true },
      { header: "마지막 연결", keys: ["last_arrival_at"], width: 190, time: true },
      { header: "마지막 분리", keys: ["last_removal_at"], width: 190, time: true },
      { header: "드라이브", keys: ["drive_letters", "drive_letter"], width: 90, list: true },
      {
        header: "VID/PID",
        keys: ["vid", "pid"],
        width: 120,
        mono: true,
        get: (d) => [flatValue(d.vid), flatValue(d.pid)].filter(Boolean).join("/"),
        presets: [],
      },
      { header: "키 경로", keys: ["usb_key_path", "key_path", "key"], width: 320, mono: true, presets: [] },
    ],
  },
  sam: {
    types: [
      "windows-sam-account",
      "windows-sam-account-candidate",
      "windows-sam-group",
      "windows-sam-group-candidate",
    ],
    columns: SAM_COLUMNS,
  },
  task: {
    types: ["task-scheduler-task"],
    columns: [
      { header: "작업 경로", keys: ["task_uri"], width: 260 },
      { header: "명령", keys: ["command", "command_line"], width: 280, mono: true },
      { header: "작성자", keys: ["author"], width: 140 },
      { header: "트리거", keys: ["trigger_types"], width: 160, list: true },
    ],
  },
  "wmi-persistence": {
    types: ["wmi-persistence-candidate", "wmi-repository-file"],
    columns: [
      { header: "표식 종류", keys: ["marker_kind"], width: 190 },
      { header: "클래스 표식", keys: ["marker_class", "entry_name"], width: 220, mono: true },
      { header: "원본 오프셋", keys: ["source_offset"], width: 120, mono: true },
      { header: "WQL 질의 후보", keys: ["wql_candidates"], width: 300, mono: true, list: true },
      { header: "명령/경로 후보", keys: ["command_candidates"], width: 300, mono: true, list: true },
      { header: "신뢰도", keys: ["parser_confidence"], width: 110 },
    ],
  },
};

/**
 * The catalogue family of the grid (viewer-families U-F3): the one family of the 유형 filter's
 * types, else the one family claiming the kind. Mixed kinds have none (KIND_COLUMNS fallback).
 */
export function resolveArtifactFamily(
  kind: string | undefined,
  types?: readonly string[],
): CatalogFamily | undefined {
  return familyForTypes(types) ?? (types?.length ? undefined : familyForKind(kind));
}

// WHY: a one-rule 특이사항 list (no kind, no 유형) holds only rows of that rule's catalogue family, so the family's evidence columns (사진: GPS 위도·경도) replace the mixed summary cells; the rows, filters and counts stay exactly the server's.
export function artifactColumnTypes(
  kind: string | undefined,
  types: readonly string[] | undefined,
  flags: readonly string[] | undefined,
): readonly string[] | undefined {
  if (kind || types?.length || flags?.length !== 1) return types;
  const family = familyById(ruleById(flags[0] as string)?.family ?? "");
  return family?.types.length ? family.types : types;
}

/** The type family every selected type belongs to (one family only), else undefined. */
export function artifactTypeFamily(types: readonly string[] | undefined): string | undefined {
  if (!types?.length) return undefined;
  const catalogued = familyForTypes(types);
  if (catalogued) return `catalog:${catalogued.id}`;
  for (const [family, def] of Object.entries(TYPE_FAMILY_COLUMNS)) {
    if (types.every((type) => def.types.includes(type))) return family;
  }
  return undefined;
}
