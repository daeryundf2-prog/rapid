import {
  type CollectionId,
  type ColumnFilter,
  type RecordFieldFilters,
  type RecordFieldKey,
  recordFieldsKey,
} from "../../../contracts/collection";
import type { IconName } from "../../../icons";
import type { ExplorerView } from "../../../router";
import type { AnalysisNodeId } from "../../analysis/kinds";

export interface DomainTarget {
  collection: CollectionId;
  kind?: string;
  /** Server `artifact_type=` filter (route `types=`). */
  types?: string[];
  /** WHY: evidence: the view the node opens in (route `view=`), when it is not the usual one of its kind. */
  view?: ExplorerView;
  /** File extensions (route `ext=`, applied to loaded rows). */
  ext?: string[];
  /** Server files category (`GET /files?category=<id>`, route `category=`; `/tree` node `files:<id>`). */
  fileCategory?: string;
  /**
   * Files listing scope: "inventory" = every scanned file incl. the categories the scan did not
   * select (`GET /files?scope=inventory`, route `category=inventory[:<id>]`). Default: candidates.
   */
  fileScope?: "inventory";
  /** Promoted record-field columns opened with the node (route `cols=details.<key>`). */
  cols?: string[];
  /**
   * Column filters on the loaded rows (route `cf=`): a filtered view of its types, never their
   * primary node, and left out of the domain total.
   */
  cf?: ColumnFilter[];
  /** Count from this numeric field of the kind's `/tree` node instead of the per-type counts. */
  countField?: string;
  /**
   * Exact record-field filters the server applies (`browser=` / `service=`, route the same; r2
   * console fix M2). Counted from the kind's `/tree` `field_type_counts`; a filtered view of its
   * types, never their primary node, and left out of the domain total.
   */
  fields?: RecordFieldFilters;
  /**
   * Event-log channel group (`/tree` `artifacts:eventlog` `channel_groups[].id`): the count comes
   * from that group; the node opens the kind with the `evt_channel_group` filter (server
   * `channel_group=`).
   */
  channelGroup?: string;
  /** Analysis results node (collection "analysis"). */
  analysis?: AnalysisNodeId;
  /**
   * Sub-view of an analysis node (R3 §3.3, with a `cf` on `f:source` / `f:signature_kind` /
   * `f:recovery_method` / `f:in_use` the rows API applies exactly): count = sum of `<field>[key]`
   * of the newest completed job's summary (all keys when `keys` is empty).
   */
  analysisCount?: { field: "source_counts" | "source_in_use_counts" | "kind_counts"; keys: string[] };
  /** Why an analysis sub-view is empty while its job never ran (replaces the generic reason). */
  neverRanReason?: string;
  /** 파일 시스템 탐색기 (r4 §2.2): open the files listing with the folder tree at this folder (`""` = root). */
  dir?: string;
}

export interface DomainNodeDef {
  id: string;
  label: string;
  target: DomainTarget;
  icon?: IconName;
  /**
   * Tooltip (e.g. the 특이사항 rule a sub-view cross-links, cross-links between related nodes in
   * different domains); replaces the column-filter and record-field notes.
   */
  note?: string;
  /**
   * Rows that are not evidence records (`*-string-candidate` pivots): the node stays listed but
   * dimmed with NON_EVIDENCE_NOTE, and its count never adds to the domain total.
   */
  nonEvidence?: boolean;
  /**
   * Cross-listing of a type whose primary node lives in another domain (자동 실행/지속성 also
   * under 침해사고): same request, not the type's primary node.
   */
  crossRef?: boolean;
  /**
   * Bulk / auxiliary rows (레지스트리 키 트리, Prefetch 참조 경로, 브라우저 수집 오류): listed and
   * openable, but left out of the domain total so the main counts are evidence records.
   */
  detail?: boolean;
  /** Korean names of the node's types when it maps several (유형 filter list). */
  typeLabels?: Readonly<Record<string, string>>;
  /**
   * Kind-wide catch-all ("… 전체"): reaches every type of the kind (also ones without a typed
   * node), but never adds to the domain total — the kind's types are spread over several domains.
   */
  catchAll?: boolean;
  /**
   * Sub-nodes (실행 흔적 › Amcache › 드라이버 …). A node with children is a group: its target is
   * the union of its evidence children; only the leaves are primary nodes and count in the total.
   */
  children?: DomainNodeDef[];
  /**
   * Shown first in its group (the messages of an app, then its pictures): `orderGroup` keeps
   * lead nodes in table order before the Korean-sorted rest.
   */
  lead?: boolean;
  /**
   * Children generated per value of a record field (`/tree` `field_type_counts`): one node per
   * value with rows of `types`, filtered server-side (`<field>=<value>`); values with 0 rows of
   * those types get no node (데스크톱 메신저 › 앱별 보기 › Slack …).
   */
  fieldChildren?: { field: RecordFieldKey; types: string[] };
}

/**
 * Order of a group's children (and a domain's nodes, r2 console fix m6): lead nodes in table
 * order, then evidence nodes, then detail (bulk / auxiliary) nodes, then views (column- or
 * field-filtered, per-value groups) — each part in Korean collation (`localeCompare("ko")`).
 */
export function orderGroup(nodes: readonly DomainNodeDef[]): DomainNodeDef[] {
  const rank = (node: DomainNodeDef) =>
    node.lead
      ? 0
      : node.fieldChildren || node.target.cf?.length || recordFieldsKey(node.target.fields)
        ? 3
        : node.detail || node.nonEvidence || node.catchAll
          ? 2
          : 1;
  const ko = new Intl.Collator("ko");
  return nodes
    .map((node, index) => ({ node, index }))
    .sort((a, b) => {
      const ra = rank(a.node);
      const rb = rank(b.node);
      if (ra !== rb) return ra - rb;
      if (ra === 0) return a.index - b.index;
      return ko.compare(a.node.label, b.node.label) || a.index - b.index;
    })
    .map((entry) => entry.node);
}

/**
 * Cross-link of the two cloud-sync sources (r2 console fix m10): the browser provider's sync-DB
 * rows (웹·브라우저) and the sync clients' account / file / event rows (클라우드).
 */
export const CLOUD_SYNC_CROSS_NOTE =
  "같은 질문의 다른 원본: 웹·브라우저 › 클라우드 저장소 동기화(브라우저 측 DB)와 클라우드 › 동기화 계정·폴더/파일/이벤트(동기화 클라이언트)를 함께 보세요";

/**
 * Cross-link of the PCA sources (R3 O1): the PCA text files (실행 흔적) and the Compatibility
 * Assistant Store / Persisted registry values (레지스트리 › 프로그램 호환성 도우미, also listed under
 * 실행 흔적) answer the same question — "was this program run here".
 */
export const PCA_CROSS_NOTE =
  "같은 질문의 다른 원본: 실행 흔적 › 프로그램 호환성 도우미(PCA 기록 파일: 실행·PCA 이벤트 시각)와 레지스트리 › 프로그램 호환성 도우미(Compatibility Assistant Store: 키 마지막 기록)를 함께 보세요";

/** Tooltip of a non-evidence node (string pivots the parser could not tie to a record). */
export const NON_EVIDENCE_NOTE =
  "문자열 후보: 레코드 구조로 해석되지 않은 문자열 피벗입니다. 증거 레코드가 아니므로 개수 합계에서 뺍니다.";

export interface DomainDef {
  id: string;
  label: string;
  icon: IconName;
  nodes: DomainNodeDef[];
}

export const a = (kind: string, types?: string[]): DomainTarget =>
  types ? { collection: "artifacts", kind, types } : { collection: "artifacts", kind };
export const files = (category: string): DomainTarget => ({ collection: "files", fileCategory: category });
export const inventory = (category?: string): DomainTarget => ({
  collection: "files",
  fileScope: "inventory",
  ...(category ? { fileCategory: category } : {}),
});
export const derived = (table: string): DomainTarget => ({ collection: "derived", kind: table });
export const userActivity = (category: string): DomainTarget => ({
  collection: "user-activity",
  kind: category,
});

export const run = (analysis: AnalysisNodeId): DomainTarget => ({
  collection: "analysis",
  kind: analysis,
  analysis,
});

/**
 * ntfs-meta rows of `details.source` values (R3 §3.3: mft+usn, timestamp-mismatch,
 * logfile-transaction). The grid picks the source's catalogue family columns itself
 * (grid/columns/analysis.ts `analysisFamily`): no promoted `cols`.
 */
export const ntfsRows = (sources: string[]): DomainTarget => ({
  ...run("ntfs-meta"),
  cf: [{ col: "f:source", op: ":", value: sources.join(",") }],
  analysisCount: { field: "source_counts", keys: sources },
  neverRanReason: NTFS_META_NEVER_RAN,
});

/**
 * WHY: a deleted MFT record keeps the timestamp values of a file no longer on the volume, so in-use
 * (`true`) and deleted (`false`) records have separate nodes (server `in_use=`).
 */
export const ntfsMismatchRows = (inUse: boolean): DomainTarget => ({
  ...ntfsRows(["timestamp-mismatch"]),
  cf: [
    { col: "f:source", op: ":", value: "timestamp-mismatch" },
    { col: "f:in_use", op: ":", value: inUse ? "true" : "false" },
  ],
  analysisCount: {
    field: "source_in_use_counts",
    keys: [`timestamp-mismatch:${inUse ? "in-use" : "deleted"}`],
  },
});

/**
 * "복구됨(카빙)" of a family (R3 §3.3): carve rows `recovery_method=carved` of these signature kinds
 * (server `signature_kind=` / `recovery_method=`, core/carving.py CARVED_FAMILIES); all kinds when empty.
 */
export const carved = (kinds: string[]): DomainTarget => ({
  ...run("carve"),
  cf: [
    ...(kinds.length ? [{ col: "f:signature_kind", op: ":" as const, value: kinds.join(",") }] : []),
    { col: "f:recovery_method", op: ":", value: "carved" },
  ],
  analysisCount: { field: "kind_counts", keys: kinds },
  neverRanReason: CARVE_NEVER_RAN,
});

/** Label suffix of a family's carved sub-view. */
export const CARVED_LABEL = "복구됨(카빙)";
export const NTFS_META_NEVER_RAN =
  "NTFS 메타 분석 안 됨: 처리 단계에서 NTFS 메타(MFT/USN)를 실행하면 결과가 여기에 나타납니다";
export const CARVE_NEVER_RAN =
  "카빙 분석 안 됨: 처리 단계에서 카빙을 실행하면 복구된 파일이 여기에 나타납니다";
/** Signature kinds per family (core/carving.py CARVED_FAMILIES). */
export const CARVED_KINDS = {
  audio: ["wav", "mp3", "m4a"],
  video: ["mp4"],
  images: ["jpeg", "png", "gif"],
  documents: ["pdf", "docx", "xlsx", "pptx", "hwp", "hwpx"],
  archives: ["zip", "7z", "rar"],
  email: ["eml"],
  executables: ["pe"],
  eventlog: ["evtx"],
  databases: ["sqlite"],
} as const;
