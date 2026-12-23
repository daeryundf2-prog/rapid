import type { AnalysisState } from "../../../api/analyses";
import type { ReviewCounts, SavedSearch } from "../../../api/caseDb";
import type { EvidenceSource } from "../../../api/dashboard";
import type { RunSummary, RunTree } from "../../../api/runs";
import type { ColumnFilter, RecordFieldFilters } from "../../../contracts/collection";
import type { IconName } from "../../../icons";
import type { Grade } from "../../flags/catalog";
import type { CaseRoute } from "../adapter";

export type RouteTail = Omit<CaseRoute, "runId">;

/** Route a domain node opens: the tail plus its server / loaded-row filters. */
export type DomainRoute = RouteTail & {
  types?: string[];
  ext?: string[];
  cols?: string[];
  cf?: ColumnFilter[];
  /** 특이사항 nodes (U-F4): `flag=` / `flag_grade=`. */
  flags?: string[];
  flagGrade?: Grade;
  /** Exact record-field filters (`browser=` / `service=`, server-side). */
  fields?: RecordFieldFilters;
  /** 파일 시스템 탐색기 folder (`dir=`; `""` = volume root). */
  dir?: string;
};

export interface TreeModelNode {
  /** Unique, stable id (also the DOM key). */
  id: string;
  label: string;
  /** Number or short text ("17/24"); undefined = no count shown. */
  count?: number | string;
  route: RouteTail;
  children?: TreeModelNode[];
  /** Korean reason the node cannot be opened now (U3). */
  disabledReason?: string;
  /** Overrides plain navigation (saved searches). */
  activate?: () => void;
  /** Leading glyph (category / kind / evidence nodes). */
  icon?: IconName;
  /** Bold count (category parents, X11). */
  strongCount?: boolean;
  /** Shortcut node whose route another node owns: never rendered as selected. */
  noSelect?: boolean;
  /** Short marker after the label ("선택됨"). */
  marker?: string;
  /** Domain nodes: the full route to open (kind + `types=` / `ext=` / `cols=` / `cf=` filters). */
  target?: DomainRoute;
  /** Domain nodes: selected when the current route has this key (`targetKey`). */
  selectKey?: string;
  /** Group headers (domains, 전체 보기): click / Enter expands or collapses; never navigates. */
  toggleOnly?: boolean;
  /** Openable but dimmed (non-evidence string pivots); `note` says why. */
  dimmed?: boolean;
  /** Tooltip of an openable node (dimmed / skipped-provider explanations). */
  note?: string;
  /** Kind nodes: flagged rows per highest grade (`/tree` `flag_counts`), shown as a badge. */
  flagCounts?: Partial<Record<Grade, number>>;
  /**
   * U-F7: why the node is hidden by default (count 0, never-run analysis, kind absent from the
   * run). Groups and domains are hidden when every child is.
   */
  hiddenReason?: string;
  /** Question nodes: what the opened list holds, in plain words; `remark` = what it leaves out or cannot read. */
  caption?: string;
  remark?: string;
  checkedEmpty?: boolean;
}

export interface TreeModelInput {
  summary?: RunSummary;
  tree?: RunTree;
  review?: ReviewCounts;
  saved?: SavedSearch[];
  live?: { active: boolean; completed: number | null; total: number | null };
  onOpenSavedSearch?: (search: SavedSearch) => void;
  /** `GET /api/runs/{id}/dashboard` evidence_source (X2/X17). */
  evidence?: EvidenceSource;
  /** `GET /api/runs/{id}/analyses` (newest first); undefined while unknown. */
  analyses?: AnalysisState[];
}
