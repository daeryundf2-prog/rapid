import { artifactTypeLabel } from "../../../filters/typeLabels";
import type { ColumnSpec } from "../../types";
import { eventMessage } from "../artifactSummary";
import { col, fieldStr } from "../common";
import { familyLayout, familyWidthPriority, flagsColumn, mixedSummaryColumns } from "../families";
import { withCopyTime } from "../files";
import { mailsOnly } from "../mail";
import { typeChipCell } from "../StatusCells";
import { detailsOf, kindColumn } from "./kindColumn";
import { KIND_COLUMNS } from "./kindTables";
import { artifactTypeFamily, resolveArtifactFamily, TYPE_FAMILY_COLUMNS } from "./typeFamilies";

/** eventlog message keys in display order (the summary shows the first present one). */
export const EVENT_MESSAGE_KEYS = ["message", "rendered_message", "event_message"];

/** 유형: a chip (the web-log node filters on it server-side, `artifact_type=`). */
const typeColumn = col.field("type", "유형", 160, ["analysis", "compact"], (r) => r.artifactType, {
  render: typeChipCell,
  // The chip reads the Korean type name; the hover keeps the exact artifact_type id.
  tooltip: (r) => {
    const id = r.artifactType ?? "";
    const label = id ? artifactTypeLabel(id) : null;
    return label ? `${label} (${id})` : id;
  },
});

const eventColumns = [
  col.field("eventId", "이벤트ID", 90, ["analysis", "compact"], (r) => fieldStr(r, "eventId"), {
    sortKey: "details.event_id",
    fieldKeys: ["event_id"],
  }),
  col.field("channel", "채널", 120, ["analysis", "compact"], (r) => fieldStr(r, "channel")),
];

const messageColumn = col.field(
  "detail",
  "메시지",
  420,
  ["analysis"],
  (r) =>
    r.artifactType === "eventlog-event" ? eventMessage(detailsOf(r), "message") : fieldStr(r, "detail"),
  {
    fieldKeys: EVENT_MESSAGE_KEYS,
    // The grid picks the first of these present in the loaded rows (the key the cells show first).
    sortCandidates: EVENT_MESSAGE_KEYS,
    sortHintFor: messageSortHint,
    sortKey: "details.event_message",
    sortHint: messageSortHint("event_message"),
  },
);

/** WHY: a verified native preview may omit its generated header in the cell; sorting uses the source evidence field. */
export function messageSortHint(key: string): string {
  return key === "event_message" ? "메시지 정렬 (원문 event_message 기준)" : `메시지 정렬 (${key} 기준)`;
}

const detailColumn = col.field("detail", "내용", 320, ["analysis"], (r) => fieldStr(r, "detail"));

/** Kind layouts keep the summary column, off by default (the kind columns carry the detail). */
const quietDetailColumn: ColumnSpec = { ...detailColumn, presets: [] };

/** Server-sorted on `timestamp` (first TIME_KEYS value, the same rule as the server). */
const timeColumn: ColumnSpec = { ...withCopyTime(col.timestamp(170)), sortKey: "timestamp" };

const tail = [
  // WHY: the parser id ("windows-registry") names the collector, not evidence; it stays in the 원본 preset and the column menu.
  col.field("provider", "파서", 130, ["source"], (r) => r.provider),
  col.field("rules", "탐지 규칙", 160, ["source"], (r) => fieldStr(r, "matchedRules")),
  col.field("supported", "지원", 70, ["source"], (r) => (r.fields.supported === false ? "미지원" : "")),
  col.path(420, ["source"]),
  col.sha256(),
];

/**
 * Generic artifact layout (all artifacts, category nodes, kinds without a layout), visual-polish
 * S4: 시각 · 유형 · 항목 · 경로 · 선별. The summary text stays one click away in the column menu.
 */
export const defaultColumns = (): ColumnSpec[] => [
  // Default width = minimum width: 항목 takes the slack (DataGrid fitColumnWidths); a narrow
  // grid hides 경로 → 선별 → 시각 → 유형 instead of truncating everything (ARTIFACT_PRIORITY).
  // 시각 is in 출처 중심 too: a source review still needs the time (review B2-6).
  { ...timeColumn, width: 140, minWidth: 140, presets: ["analysis", "compact", "source"] },
  // 130px: the colour dot + ~14 characters ("cloud-messaging") without an ellipsis.
  { ...typeColumn, width: 130, minWidth: 130 },
  { ...col.title("항목", 220), minWidth: 220 },
  // 특이사항 (U-F4): hidden while no loaded row carries a flag (empty default column, ARTIFACT_PRIORITY).
  flagsColumn(["analysis", "compact"]),
  col.path(200, ["analysis", "source"]),
  { ...col.review(), width: 88, minWidth: 88 },
  quietDetailColumn,
  // 파서 moves to 출처 중심 here: the default shows exactly the five columns above.
  ...tail
    .filter((column) => column.id !== "path")
    .map((column): ColumnSpec => (column.id === "provider" ? { ...column, presets: ["source"] } : column)),
];

/**
 * Mixed-family grid (U-F8, AXIOM's 혼합 아티팩트 격자): every artifact, a category / domain node
 * over several kinds, or a 유형 filter spanning families. Instead of one family's columns, four
 * summary columns whose cells carry their own label above the value (the row's family decides
 * what 주요 / 지원 / 추가 / 시각 are); one family resolves to its catalogue layout instead.
 */
export function isMixedGrid(kind: string | undefined, types?: readonly string[]): boolean {
  if (resolveArtifactFamily(kind, types)) return false;
  return !kind || (types?.length ?? 0) > 1;
}

// 날짜 및 시각 leads (P1, like the generic 시각 · 유형 · 항목 layout): the first column stays in view
// (sticky) however wide the summary columns make the grid, at 1440px beside the viewer and 1024px.
const mixedColumns = (): ColumnSpec[] => {
  const [time, ...summary] = mixedSummaryColumns();
  return [
    time as ColumnSpec,
    { ...typeColumn, width: 130, minWidth: 130 },
    { ...col.title("항목", 220), minWidth: 150 },
    flagsColumn(["analysis", "compact"]),
    ...summary,
    { ...col.review(), width: 88, minWidth: 88 },
    { ...timeColumn, presets: ["source"] },
    col.path(200, ["source"]),
    quietDetailColumn,
    ...tail
      .filter((column) => column.id !== "path")
      .map((column): ColumnSpec => (column.id === "provider" ? { ...column, presets: ["source"] } : column)),
  ];
};

/** Mixed layout priority: 항목 > 날짜 및 시각 > 주요 > 특이사항 > 유형 > 지원 > 추가 > 선별. */
export const MIXED_PRIORITY = [
  "title",
  "sum:time",
  "sum:main",
  "flags",
  "type",
  "sum:support",
  "sum:extra",
  "review",
] as const;

/** Generic artifact layout, highest priority first: 항목 > 특이사항 > 유형 > 시각 > 선별 > 경로. */
export const ARTIFACT_PRIORITY = ["title", "flags", "type", "timestamp", "review", "path"] as const;

/**
 * Responsive layouts: the generic one and every catalogue family layout (empty core columns go
 * first, then the lowest priority by width); KIND_COLUMNS fallbacks keep their own columns.
 */
export function artifactWidthPriority(
  kind: string | undefined,
  types?: readonly string[],
): readonly string[] | undefined {
  const catalogued = resolveArtifactFamily(kind, types);
  if (catalogued) return familyWidthPriority(catalogued);
  if (isMixedGrid(kind, types) && !(kind && KIND_COLUMNS[kind])) return MIXED_PRIORITY;
  if (kind && types?.length && artifactTypeFamily(types)) return undefined;
  return kind && (kind === "eventlog" || KIND_COLUMNS[kind]) ? undefined : ARTIFACT_PRIORITY;
}

/** Default column set of one artifact kind (plan §4.3); other kinds keep the generic set. */
export function artifactColumnsForKind(kind: string | undefined, types?: readonly string[]): ColumnSpec[] {
  const catalogued = resolveArtifactFamily(kind, types);
  if (catalogued) {
    const mails = mailsOnly(types);
    return familyLayout(catalogued, {
      title: col.title(mails ? "제목" : "항목", 240),
      review: col.review(),
      type: mails ? { ...typeColumn, presets: [] } : typeColumn,
      // 이벤트 로그는 메시지 column 을 기본 열로 둔다 (sorts on the key the cells show): 카탈로그
      // core 열만으로는 "누가·무엇을 했는지"가 원문 그대로 보이지 않는다. 실제 카탈로그의 이벤트
      // 레코드 패밀리는 eventlog-event, vitest·Playwright 의 mock 카탈로그는 "eventlog".
      // 좁은 폭에서는 420px 를 다 쓰지 않고 minWidth 까지 줄어든다(familyWidthPriority 의 shrink).
      rest: [
        { ...timeColumn, presets: [] },
        catalogued.id === "eventlog" || catalogued.id === "eventlog-event"
          ? { ...messageColumn, minWidth: 200 }
          : quietDetailColumn,
        // The catalogue sets the examiner's default columns: 파서 stays in 원본 preset / 열 선택.
        ...tail.map((column) => ({ ...column, presets: column.presets.filter((p) => p !== "analysis") })),
      ],
    });
  }
  const family = kind ? artifactTypeFamily(types) : undefined;
  const defs = family ? TYPE_FAMILY_COLUMNS[family]?.columns : kind ? KIND_COLUMNS[kind] : undefined;
  if (kind === "eventlog" && !family) {
    return [
      col.title("이벤트", 320),
      col.review(),
      ...eventColumns,
      ...(defs ?? []).map(kindColumn),
      messageColumn,
      timeColumn,
      typeColumn,
      ...tail,
    ];
  }
  if (!defs) return isMixedGrid(kind, types) ? mixedColumns() : defaultColumns();
  return [
    col.title("항목", 280),
    col.review(),
    ...defs.map(kindColumn),
    // WHY: a kind layout with its own evidence time columns (마지막 연결 …) keeps the generic 시각 off by default; it repeats one of them.
    defs.some((def) => def.time) ? { ...timeColumn, presets: [] } : timeColumn,
    typeColumn,
    quietDetailColumn,
    ...tail,
  ];
}

/** details key → header of the kind's DEFAULT column that already shows it (meta tab "열로 표시"). */
export function defaultFieldHeaders(
  kind: string | undefined,
  visibleIds?: readonly string[] | null,
  types?: readonly string[],
): Map<string, string> {
  const out = new Map<string, string>();
  const visible = visibleIds ? new Set(visibleIds) : null;
  for (const column of artifactColumnsForKind(kind, types)) {
    // Only columns actually on screen (current preset + visibility); without a mounted grid the
    // analysis preset decides.
    const shown = visible ? visible.has(column.id) : column.presets.includes("analysis");
    if (!shown) continue;
    for (const key of column.fieldKeys ?? []) if (!out.has(key)) out.set(key, column.header);
  }
  return out;
}
