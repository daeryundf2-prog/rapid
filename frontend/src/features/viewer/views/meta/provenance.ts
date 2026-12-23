import type { GridRow } from "../../../../contracts/collection";
import { artifactTypeLabel } from "../../../filters/typeLabels";
import { metaLabel } from "../metaLabels";

export function provenanceEntries(row: GridRow | null): Array<[string, string]> {
  if (!row) return [];
  const out: Array<[string, string]> = [];
  // Output-file rows reuse artifactType for their kind (보고 종류 filter): call it 종류 there.
  // The type of a file or document row is its extension, which the record above names.
  if (row.artifactType && row.ref.collection !== "files" && row.ref.collection !== "docs")
    out.push([
      row.ref.collection === "outputs" ? "종류" : "아티팩트 유형",
      artifactTypeLabel(row.artifactType) ?? row.artifactType,
    ]);
  if (row.provider) out.push(["수집기", row.provider]);
  const record = row.fields.artifact_record;
  if (record && typeof record === "object") {
    for (const [key, value] of Object.entries(record as Record<string, unknown>)) {
      if (value === null || value === undefined || value === "") continue;
      if (typeof value === "object") continue;
      const label = key === "artifact_id" ? "아티팩트 ID" : metaLabel(key);
      out.push([label ? `레코드 ${label}` : `artifact_record.${key}`, String(value)]);
      if (out.length > 24) break;
    }
  }
  return out;
}

/**
 * Files rows: NTFS provenance from the newest NTFS-meta analysis (plan analysis-workbench-p1
 * U-P1-3). `joined` is false until such an analysis exists (the section then links to it).
 */
export function ntfsProvenance(
  row: GridRow | null,
  formatTime: (value: number | string | undefined) => string,
): { joined: boolean; reason: string | null; entries: Array<[string, string]> } | null {
  if (row?.ref.collection !== "files") return null;
  const record =
    row.fields.ntfs && typeof row.fields.ntfs === "object"
      ? (row.fields.ntfs as Record<string, unknown>)
      : null;
  const text = (value: unknown) =>
    typeof value === "string" || typeof value === "number" ? String(value) : "";
  const time = (value: unknown) =>
    typeof value === "string" || typeof value === "number" ? formatTime(value) : "—";
  const joined = typeof row.fields.ntfsJoinId === "string" && row.fields.ntfsJoinId !== "";
  // An NTFS-meta analysis exists but the server did not join it (too_large / no_volume_prefix / skipped).
  const reason =
    !joined && typeof row.fields.ntfsJoinReason === "string" && row.fields.ntfsJoinReason
      ? row.fields.ntfsJoinReason
      : null;
  const entries: Array<[string, string]> = [
    ["파일 시스템", text(row.fields.filesystem) || "—"],
    ["소스 이미지 경로", text(row.fields.sourceImage) || "—"],
  ];
  if (joined) {
    entries.push(
      ["MFT 엔트리", record ? text(record.entry_number) || "—" : "일치하는 MFT 레코드 없음"],
      ["생성 시각(NTFS)", time(record?.created_at)],
      ["접근 시각(NTFS)", time(record?.accessed_at)],
      ["MFT 수정 시각", time(record?.mft_modified_at)],
    );
    if (record && typeof record.in_use === "boolean")
      entries.push(["MFT 사용 중", record.in_use ? "예" : "아니오"]);
  } else if (reason) {
    entries.push(["NTFS 조인", reason]);
  }
  return { joined, reason, entries };
}
