import { fetchIndicatorsPage } from "../../../api/collections";
import { riskFlagLabel } from "../../filters/riskFlagLabels";
import type { CollectionDef } from "../types";
import { col, fieldStr, isRecord, makeRef, makeRow, str, strOrNull } from "./common";

const INDICATOR_TYPE_LABELS: Readonly<Record<string, string>> = {
  url: "주소(URL)",
  domain: "도메인",
  ip: "IP 주소",
  md5: "MD5 해시",
  sha1: "SHA-1 해시",
  sha256: "SHA-256 해시",
  email: "메일 주소",
};

const CLASSIFICATION_LABELS: Readonly<Record<string, string>> = {
  network: "네트워크",
  hash: "해시",
  global: "공인",
  private: "내부망",
  loopback: "자기 자신",
  reserved: "예약 대역",
  "non-global": "공인 아님",
};

const labelOf = (labels: Readonly<Record<string, string>>, value: string | null) =>
  value ? (labels[value] ?? value) : null;

function riskFlagsText(flags: unknown): string {
  if (!Array.isArray(flags)) return "";
  return flags
    .filter((flag): flag is string => typeof flag === "string" && flag.length > 0)
    .map((flag) => riskFlagLabel(flag) ?? flag)
    .join(", ");
}

function firstSourcePath(sources: unknown): string | null {
  if (!Array.isArray(sources)) return null;
  for (const source of sources) {
    if (!isRecord(source)) continue;
    const path = strOrNull(source.path) ?? strOrNull(source.file) ?? strOrNull(source.source_path);
    if (path) return path;
  }
  return null;
}

export const indicatorsCollection: CollectionDef = {
  id: "indicators",
  label: "IOC",
  source: "paged",
  fetch: (runId, query, signal) =>
    fetchIndicatorsPage(runId, query.offset, query.limit, signal, query.text, query.artifactTypes),
  mapRow: (raw, position) => {
    // WHY: a q/type-filtered evidence page numbers its indicators by `record_index` (text_filter.filter_indexed_rows); the page position names another indicator.
    const index =
      typeof raw.record_index === "number" && Number.isInteger(raw.record_index) && raw.record_index >= 0
        ? raw.record_index
        : position;
    return makeRow(
      makeRef("indicators", `/indicators/${index}`),
      {
        title: strOrNull(raw.value) ?? `지표 ${index + 1}`,
        sourcePath: firstSourcePath(raw.sources),
        artifactType: strOrNull(raw.type),
      },
      {
        count: typeof raw.count === "number" ? raw.count : null,
        classification: str(raw.classification),
        riskFlags: riskFlagsText(raw.risk_flags),
        sourceCount: Array.isArray(raw.sources) ? raw.sources.length : 0,
      },
    );
  },
  columns: [
    col.field("type", "유형", 100, ["analysis", "compact"], (r) =>
      labelOf(INDICATOR_TYPE_LABELS, r.artifactType),
    ),
    col.title("값", 380),
    col.review(),
    col.field("classification", "분류", 120, ["analysis", "compact"], (r) =>
      labelOf(CLASSIFICATION_LABELS, fieldStr(r, "classification") || null),
    ),
    col.field(
      "count",
      "건수",
      70,
      ["analysis", "compact"],
      (r) => (r.fields.count as number | null) ?? null,
      {
        align: "right",
      },
    ),
    col.field("riskFlags", "위험 표지", 180, ["analysis"], (r) => fieldStr(r, "riskFlags")),
    col.path(360, ["source"]),
  ],
};
