// biome-ignore-all lint/a11y/useSemanticElements: virtualized ARIA grid; rows are positioned divs, not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex; only the focused row is focusable by design

import { useQuery } from "@tanstack/react-query";
import {
  getCoreRowModel,
  getSortedRowModel,
  type LegacyColumnDef,
  useLegacyTable,
} from "@tanstack/react-table/legacy";
import { defaultRangeExtractor, type Range, useVirtualizer } from "@tanstack/react-virtual";
import {
  type CSSProperties,
  memo,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { announce } from "../../a11y";
import { withdrawPolite } from "../../a11y/announcer";
import { DisabledReason } from "../../a11y/primitives";
import { ApiError, downloadFile } from "../../api/client";
import { DOCS_MATCHED } from "../../api/collections";
import type { RunExtractResult } from "../../api/extract";
import { getExportContext, requireCsvExport } from "../../api/reviewTools";
import { getRunTree } from "../../api/runs";
import { VerdictShape } from "../../components/VerdictGlyph";
import { WaitPanel } from "../../components/WaitPanel";
import { ZoneTime } from "../../components/ZoneTime";
import type { CollectionRef, GridRow } from "../../contracts/collection";
import type { CommandContext } from "../../contracts/command";
import { Icon } from "../../icons";
import { useRoute as useShellRoute, useTimezone } from "../../state/hooks";
import { rowKeyOf } from "../../state/slices/selection";
import { emit, gridSorted, surfaceOf } from "../../telemetry/telemetry";
import { headerZone, zoneName } from "../../utils/time";
import { runCommandId } from "../analysis/commands";
import { setColumnFilter } from "../filters/columnFilters";
import type { FilterBarVariant } from "../filters/FilterBar";
import { hasActiveFilters } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { hasClock } from "../filters/rowConditions";
import { noteKindTypeCounts, useCatalog } from "../flags/catalog";
import { downloadCsv } from "../review/csv";
import { csvFileName } from "../review/gridTools";
import { flagsPartialNotice, flagsUnavailableReason, mergedKindNode, policyAbsences } from "../tree/model";
import { ErrorState } from "../views/ViewState";
import { useDensity, useGridLocalStore, useRoute, useSelection, useToast, useViewerTarget } from "./adapter";
import { BatchBar, batchBarState } from "./BatchBar";
import { ColumnFilterRow } from "./ColumnFilterRow";
import { ColumnNote, columnNoteScope, type HiddenColumnNote } from "./ColumnNote";
import { collectionDef, lockedColumnId, presetColumnIds } from "./columns";
import { analysisFamily } from "./columns/analysis";
import { artifactColumnTypes, artifactTypeFamily, resolveArtifactFamily } from "./columns/artifacts";
import { isRecord, rowMark } from "./columns/common";
import { auxColumnIds } from "./columns/families";
import {
  colsToKeys,
  effectiveFieldCols,
  fieldColumnId,
  listKeysIn,
  promotedColumn,
  readStoredFieldColumns,
  toggleFieldCol,
  writeStoredFieldColumns,
} from "./columns/fieldColumns";
import { ntfsJoinOf } from "./columns/files";
import { GridEmpty, GridEmptyFilters, type GridEmptyState } from "./GridEmpty";
import { ColumnMenu, DocsMatchedToggle, GridFooter, GridToolbar } from "./GridToolbar";
import {
  buildViewerTarget,
  followFocusKey,
  type GridCommandHost,
  rowFocusTarget,
  runBatch,
  runNote,
  useGridCommands,
} from "./gridCommands";
import {
  type AutoHideReason,
  autoHideKeep,
  compareValues,
  displayText,
  emptyColumnIds,
  exportColumnSpecs,
  fitColumnWidths,
  formatCount,
  indexFromRef,
  matchesFilter,
  priorityHiddenColumns,
  uniformColumns,
} from "./gridUtils";
import { ReportStrip } from "./ReportStrip";
import { RowMenu } from "./RowMenu";
import { draftColumns, draftCsv, draftSelection } from "./reportDraft";
import {
  type CellValue,
  type ColumnSpec,
  DENSITY_ROW_HEIGHT,
  type GridPreset,
  STACKED_ROW_HEIGHT,
} from "./types";
import {
  artifactTypesOfTree,
  categoryScopeText,
  PAGE_SIZE,
  SORT_POLL_MS,
  useCollectionQuery,
} from "./useCollectionQuery";
import { filteredCount, useGridAnnouncement } from "./useGridAnnouncement";
import "./grid.css";

interface RowValueReader {
  getValue: (id: string) => unknown;
  original: GridRow;
}
type SortingState = { id: string; desc: boolean }[];
type VisibilityState = Record<string, boolean>;
type ColumnSizingState = Record<string, number>;

/** Checkbox 16 + gap 2 + verdict glyph slot 14 + gap 2 + row-menu button 20 + padding 2×4 (F2: the
 *  verdict lives in this sticky cell so width-priority column hiding can never drop it). 62, not
 *  the roomier 76: 1280px beside the viewer (grid ≈ 512px) keeps 이름 · 수정 · 크기 (review #99). */
const SELECT_COL_WIDTH = 62;
/** The column menu moved to the 조건 줄 (U-F1): the header keeps no room for it. */
const HEAD_TOOLS_WIDTH = 0;
/** The header row is 32px at every density (visual-polish U-V4); rows follow the density. */
const HEADER_HEIGHT = 32;
const EMPTY_ROWS: GridRow[] = [];
/** Skeleton rows while the first page loads (review #11). */
const SKELETON_ROWS = [1, 2, 3, 4, 5, 6, 7, 8];
/** Rows a Shift range loads by itself before it stops and says so. */
const RANGE_LOAD_CAP_ROWS = 5000;
const PRESETS: readonly GridPreset[] = ["analysis", "compact", "source", "axiom"];
/** AXIOM preset (X13): the tag/status chip column is pinned right after the select cell. */
const AXIOM_PINNED = "tagstatus";

/** Header-sort reasons on the artifacts grid (server sort only; no silent "loaded rows only" sort). */
export const SORT_COLUMN_REASON = "이 열은 전체 정렬을 지원하지 않습니다";
export const SORT_KIND_REASON = "유형을 하나 선택하면 전체 정렬할 수 있습니다";
export const SORT_ANALYSIS_REASON = "분석 결과를 선택하면 전체 정렬할 수 있습니다";
/** A sorted deep link re-asks for the row's position while the index builds (1 s apart). */
export const LOCATE_MAX_TRIES = 60;

export interface DataGridProps {
  /** Overrides the route's run id (tests, embedding). */
  runId?: string | null;
  /** Overrides the route's collection. */
  collection?: CollectionRef;
  /** Initial column preset. */
  initialPreset?: GridPreset;
}

type Anchor = { x: number; y: number } | null;

function readPreset(fallback: GridPreset): GridPreset {
  try {
    const stored = window.localStorage.getItem("rapidtriage.grid.preset");
    if (stored && (PRESETS as readonly string[]).includes(stored)) return stored as GridPreset;
  } catch {
    // Storage may be unavailable; the default preset applies.
  }
  return fallback;
}

function visibilityFor(columns: ColumnSpec[], preset: GridPreset): VisibilityState {
  const visible = new Set(presetColumnIds(columns, preset));
  const locked = lockedColumnId(columns);
  return Object.fromEntries(columns.map((c) => [c.id, c.id === locked || visible.has(c.id)]));
}

interface RowViewProps {
  row: GridRow | undefined;
  index: number;
  top: number;
  height: number;
  selected: boolean;
  focused: boolean;
  specs: ColumnSpec[];
  widths: number[];
  /** Sticky `left` offset per visible column (undefined = scrolls). */
  lefts: (number | undefined)[];
  onMenuButton: (index: number, target: HTMLElement) => void;
  /** The row menu is open for this row (trigger aria-expanded). */
  menuOpen: boolean;
  /** Id of the row menu element (trigger aria-controls). */
  menuId: string;
  onToggle: (index: number, checked: boolean) => void;
  /** aria-rowindex of data row 0 (2, or 3 under the column filter row). */
  ariaRowOffset: number;
  /** Display-zone name the time headers carry ("KST"): `zoneInHeader` cells leave it out. */
  headerZone: string;
}

const RowView = memo(function RowView(props: RowViewProps) {
  const { row, index, top, height, selected, focused, specs, widths, lefts, headerZone: zone } = props;
  const style = { transform: `translateY(${top}px)`, height };
  if (!row) {
    return (
      <div
        role="row"
        aria-rowindex={index + props.ariaRowOffset}
        aria-busy="true"
        className="grid-row grid-row-loading"
        style={style}
      >
        <div role="gridcell" className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }} />
        {specs.map((spec, i) => (
          <div
            key={spec.id}
            role="gridcell"
            className={`grid-cell${lefts[i] !== undefined ? " grid-cell-first" : ""}`}
            style={{ width: widths[i], left: lefts[i] }}
          >
            <span className="grid-skeleton" aria-hidden="true" />
          </div>
        ))}
      </div>
    );
  }
  const mark = rowMark(row);
  return (
    <div
      role="row"
      aria-rowindex={index + props.ariaRowOffset}
      aria-selected={selected}
      tabIndex={focused ? 0 : -1}
      data-index={index}
      data-row-key={row.rowKey}
      data-mark={mark?.id}
      aria-description={mark ? `검토 표시: ${mark.label}` : undefined}
      className={`grid-row${selected ? " is-selected" : ""}${focused ? " is-focused" : ""}`}
      style={style}
    >
      <div role="gridcell" className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }}>
        <input
          type="checkbox"
          tabIndex={-1}
          aria-label={`${row.title || "행"} 선택`}
          checked={selected}
          onChange={(event) => props.onToggle(index, event.target.checked)}
          onClick={(event) => event.stopPropagation()}
        />
        {/* Fixed verdict slot (F2): same place on every row, empty when unmarked; the row's
            aria-description names the verdict, so the shape itself is hidden from AT. */}
        <span className="grid-verdict" aria-hidden="true" title={mark?.label}>
          {mark ? <VerdictShape status={mark.id} /> : null}
        </span>
        <button
          type="button"
          tabIndex={-1}
          className="grid-rowmenu-btn"
          aria-label="행 메뉴"
          aria-haspopup="menu"
          aria-expanded={props.menuOpen}
          aria-controls={props.menuOpen ? props.menuId : undefined}
          onClick={(event) => {
            event.stopPropagation();
            props.onMenuButton(index, event.currentTarget);
          }}
        >
          <Icon name="more" />
        </button>
      </div>
      {specs.map((spec, i) => {
        const text = displayText(spec, row);
        return (
          <div
            key={spec.id}
            role="gridcell"
            data-col={spec.id}
            className={`grid-cell${lefts[i] !== undefined ? " grid-cell-first" : ""}${spec.mono ? " is-mono" : ""}${spec.align === "right" ? " is-right" : ""}`}
            style={{ width: widths[i], left: lefts[i] }}
            title={spec.tooltip ? spec.tooltip(row) : text}
          >
            {spec.render ? (
              spec.render(row)
            ) : text ? (
              <span className="grid-cell-text">
                {/* A time column's header names the zone: the eye skips it, copy keeps it. */}
                {spec.zoneInHeader ? <ZoneTime text={text} zone={zone} /> : text}
              </span>
            ) : (
              // Empty value: a muted dash, never a blank cell (visual-polish B2 #2).
              <span className="grid-cell-empty" aria-hidden="true">
                —
              </span>
            )}
          </div>
        );
      })}
    </div>
  );
});

export function DataGrid(props: DataGridProps = {}) {
  const route = useRoute();
  const runId = props.runId !== undefined ? props.runId : route.runId;
  // Time headers name the display zone once ("시각 (KST)"); a zone change renames them.
  const { timezone } = useTimezone();
  const timeHeaderZone = headerZone(timezone);
  const ref = props.collection ?? route.collection;
  const def = collectionDef(ref.id);
  // A 유형 filter of one artifact-type family (다운로드 · USB · SAM …) picks that family's columns.
  const filterTypes = useFilterStore((s) => s.filters.types);
  const filterFlags = useFilterStore((s) => s.filters.flags);
  const columnTypes = useMemo(
    () => (ref.id === "artifacts" ? artifactColumnTypes(ref.kind, filterTypes, filterFlags) : filterTypes),
    [ref.id, ref.kind, filterTypes, filterFlags],
  );
  const typeFamily = ref.id === "artifacts" ? (artifactTypeFamily(columnTypes) ?? "") : "";
  // The catalogue (bundled fallback, then the server's) picks family layouts: a new one rebuilds them.
  const catalog = useCatalog();
  const shell = useShellRoute();
  const reportable =
    runId && ["artifacts", "analysis", "files", "timeline", "docs", "indicators", "review"].includes(ref.id);
  const reporting = Boolean(reportable && shell.route.report);
  const draftContext = useQuery({
    queryKey: ["export-context", runId, ref.id === "review"],
    queryFn: () => getExportContext(runId as string, ref.id === "review"),
    enabled: reporting,
    retry: false,
  });
  const exportContext = draftContext.isError ? undefined : draftContext.data;
  const reportColumns = useMemo(
    () => (reporting && runId ? draftColumns(runId, exportContext, catalog) : []),
    [reporting, runId, exportContext, catalog],
  );
  // Shared with the tree (same query key): the run's artifact types (exact server values) for the
  // 유형 menu and the 유형(정확히) suggestions — loaded rows alone shrink once a 유형 filter applies.
  // Its per-kind type counts also give a kind the catalogue reaches only through its types (or a
  // mixed kind) its majority family layout (U-F3).
  const runTree = useQuery({
    queryKey: ["run-tree", runId],
    queryFn: () => getRunTree(runId as string),
    enabled: Boolean(runId) && ref.id === "artifacts",
    retry: false,
    staleTime: 30_000,
  });
  const kindTypeCounts =
    ref.id === "artifacts" && ref.kind
      ? mergedKindNode(runTree.data, ref.kind)?.artifact_type_counts
      : undefined;
  const [kindCountsRev, setKindCountsRev] = useState(0);
  useEffect(() => {
    if (ref.id === "artifacts" && ref.kind && noteKindTypeCounts(ref.kind, kindTypeCounts)) {
      setKindCountsRev((n) => n + 1);
    }
  }, [ref.id, ref.kind, kindTypeCounts]);
  // Analysis rows (R3 §3.3): the node's `f:source` server filter (타임스탬프 불일치, $LogFile), the
  // carve job, or the loaded rows' one artifact-type family picks catalogue columns too.
  const routeColumnFilters = useFilterStore((s) => s.filters.columns);
  // Artifacts (and analysis job rows) are sorted by the server (whole kind / whole job), never
  // client-side over the loaded pages.
  const isAnalysis = ref.id === "analysis";
  // The timeline sorts its whole (filtered) event list on the server too (`sort=timestamp`).
  const isTimeline = ref.id === "timeline";
  const serverSorted = ref.id === "artifacts" || isAnalysis || isTimeline;
  /** The kind whose columns / sort / promoted fields apply; for analysis only once a job is selected. */
  const artifactKind =
    ref.id === "artifacts" ? ref.kind : isAnalysis && ref.analysisId ? ref.kind : undefined;
  /** Promoted-column storage scope ("analysis:<kind>" keeps analysis kinds apart from artifact kinds). */
  const fieldScope = artifactKind ? (isAnalysis ? `analysis:${artifactKind}` : artifactKind) : undefined;
  /** RowRef.kind of this grid's rows: the artifact kind, or the analysis job id. */
  const rowKindOfGrid = isAnalysis ? ref.analysisId : ref.kind;
  const routeSort = artifactKind || isTimeline ? route.sort : undefined;
  // Promoted record-field columns (URL `cols=`, else the kind's stored set); kept across presets.
  const promotedCols = useMemo(() => effectiveFieldCols(route.cols, fieldScope), [route.cols, fieldScope]);
  const promotedKeys = useMemo(() => colsToKeys(promotedCols), [promotedCols]);
  const q = route.q;
  const treeTypes = useMemo(
    () => (ref.id === "artifacts" ? artifactTypesOfTree(runTree.data?.nodes, ref.kind) : []),
    [ref.id, ref.kind, runTree.data],
  );
  const cq = useCollectionQuery(
    {
      ref,
      offset: 0,
      limit: PAGE_SIZE,
      text: q || undefined,
      search: route.search,
      sort: routeSort,
      reviewReport: reporting && ref.id === "review",
    },
    { runId, typeOptions: treeTypes },
  );
  const analysisRowTypesSig =
    ref.id === "analysis" && ref.analysisId
      ? [...new Set(cq.loadedRows.map((row) => row.artifactType ?? ""))].sort().join(",")
      : "";
  const analysisRowTypes = useMemo(
    () => (analysisRowTypesSig ? analysisRowTypesSig.split(",") : []),
    [analysisRowTypesSig],
  );
  const family =
    ref.id === "artifacts"
      ? resolveArtifactFamily(ref.kind, columnTypes)
      : ref.id === "analysis" && ref.analysisId
        ? analysisFamily(ref.kind, routeColumnFilters, analysisRowTypes)
        : undefined;
  const familyId = family?.id ?? "";
  const columnKey = `${ref.id}:${ref.kind ?? ""}:${ref.analysisId ?? ""}:${typeFamily}:${familyId}:${catalog.version}:${kindCountsRev}`;
  // biome-ignore lint/correctness/useExhaustiveDependencies: columns only depend on the collection/kind/family
  const baseColumns = useMemo(
    () =>
      def.columnsFor?.(ref, columnTypes, { columnFilters: routeColumnFilters, rowTypes: analysisRowTypes }) ??
      def.columns,
    [def, columnKey],
  );
  // Promoted keys holding lists in the loaded rows: shown, but not server-sortable.
  const listSig = useMemo(
    () => [...listKeysIn(cq.loadedRows, promotedKeys)].sort().join(","),
    [cq.loadedRows, promotedKeys],
  );
  // Columns with several candidate keys sort on the first candidate present in the loaded rows
  // (the one the cells show first), e.g. eventlog 메시지: message, else event_message.
  const candidateSig = useMemo(() => {
    const picked: Record<string, string> = {};
    for (const column of baseColumns) {
      if (!column.sortCandidates) continue;
      const key = column.sortCandidates.find((k) =>
        cq.loadedRows.some((row) => {
          const details = row.fields.details;
          return isRecord(details) && details[k] !== undefined && details[k] !== null && details[k] !== "";
        }),
      );
      if (key) picked[column.id] = key;
    }
    return JSON.stringify(picked);
  }, [baseColumns, cq.loadedRows]);
  const columns = useMemo(() => {
    const picked = JSON.parse(candidateSig) as Record<string, string>;
    const resolved = baseColumns.map((column) => {
      const key = picked[column.id];
      if (!key) return column;
      return { ...column, sortKey: `details.${key}`, sortHint: column.sortHintFor?.(key) ?? column.sortHint };
    });
    if (promotedKeys.length === 0) return resolved;
    const lists = new Set(listSig ? listSig.split(",") : []);
    const takenHeaders = new Set(baseColumns.map((c) => c.header));
    return [
      ...resolved,
      ...promotedKeys.map((key) => promotedColumn(key, { list: lists.has(key), takenHeaders })),
    ];
  }, [baseColumns, candidateSig, promotedKeys, listSig]);
  const { density, setDensity } = useDensity();
  const selection = useSelection();
  const viewer = useViewerTarget();
  const toast = useToast();

  const [preset, setPreset] = useState<GridPreset>(() => readPreset(props.initialPreset ?? "analysis"));
  const [visibility, setVisibility] = useState<VisibilityState>(() => visibilityFor(baseColumns, preset));
  const [sorting, setSorting] = useState<SortingState>([]);
  const columnFilters = useFilterStore((s) => s.filters.columns);
  const storeTypes = useFilterStore((s) => s.filters.types);
  const storePath = useFilterStore((s) => s.filters.path);
  const filtersActive = useFilterStore((s) => hasActiveFilters(s.filters));
  const patchFilters = useFilterStore((s) => s.patchFilters);
  const [filterRowOpen, setFilterRowOpen] = useState(() => (columnFilters?.length ?? 0) > 0);
  const filterRowShown = !reporting && filterRowOpen && ref.id !== "intake";
  const onColumnFilter = useCallback(
    (col: string, op: "<" | ">" | ":", value: string) => {
      const current = useFilterStore.getState().filters.columns ?? [];
      patchFilters({ columns: setColumnFilter(current, col, op, value) });
    },
    [patchFilters],
  );
  const [columnSizing, setColumnSizing] = useState<ColumnSizingState>({});
  /** Default columns the user showed explicitly: never hidden for width / missing values. */
  const [pinnedColumns, setPinnedColumns] = useState<ReadonlySet<string>>(() => new Set());
  const [focusIdx, setFocusIdx] = useState(0);
  const [menuAnchor, setMenuAnchor] = useState<Anchor>(null);
  /** Row index whose menu is open (trigger aria-expanded / aria-controls). */
  const [menuRow, setMenuRow] = useState<number | null>(null);
  const menuId = useId();
  const [tagPromptOpen, setTagPromptOpen] = useState(false);
  // WHY: an extract ZIP belongs to the run it was made in; a late answer or a case switch must not show it over another run's evidence.
  const [extracted, setExtracted] = useState<{ runId: string | null; result: RunExtractResult } | null>(null);
  const extractResult = extracted?.runId === runId ? extracted.result : null;
  /** Last server-sort refusal ("unsupported"), shown in the sort status line until the next sort. */
  const [sortNotice, setSortNotice] = useState<{ identity: string | null; reason: string } | null>(null);

  const scrollRef = useRef<HTMLDivElement>(null);
  // Visible grid width (for fitColumnWidths); 0 until measured (and in jsdom).
  const [paneWidth, setPaneWidth] = useState(0);
  /** Rendered height of the floating batch bar (0 = hidden); the rows keep that much room free. */
  const [batchHeight, setBatchHeight] = useState(0);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () => setPaneWidth(el.clientWidth);
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    measure();
    return () => observer.disconnect();
  }, []);
  /** Ids of the hidden sort-key hints ("실행 파일 정렬 (executable_hint 기준)"), referenced by aria-describedby. */
  const hintPrefix = useId();
  const filterRef = useRef<HTMLInputElement>(null);
  const anchorRef = useRef<number | null>(null);
  const wantDomFocus = useRef(false);
  const userNavigated = useRef(false);
  const restoredRow = useRef(false);
  /**
   * A Shift range that spans unloaded pages, filled in as its pages arrive. `applied` is the
   * selection it last wrote: any other change to the selection (Escape, a click, another listing,
   * a batch command) means the analyst moved on, and the late pages must not overwrite it.
   */
  const pendingRange = useRef<{
    anchor: number;
    target: number;
    base: readonly string[];
    applied: ReadonlySet<string>;
    owner: symbol;
    complete: boolean;
  } | null>(null);
  const cancelRange = useCallback(() => {
    const range = pendingRange.current;
    pendingRange.current = null;
    if (range) withdrawPolite(range.owner);
  }, []);

  // Preset / collection change resets the column model and view state.
  const collectionKey = `${ref.id}:${ref.kind ?? ""}:${ref.status ?? ""}:${ref.category ?? ""}:${ref.analysisId ?? ""}`;
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset only when the collection or preset changes
  useEffect(() => {
    setVisibility(visibilityFor(columns, preset));
    setPinnedColumns(new Set());
  }, [collectionKey, preset, typeFamily, familyId, catalog]);
  // 파일 시스템 탐색기: another folder is another listing (focus / selection), same columns.
  const listingKey = `${collectionKey}:${ref.dir ?? ""}:${ref.recursive ? "r" : ""}:${ref.special ?? ""}`;
  // Reset only when the collection (or the explorer folder) changes.
  useEffect(() => {
    setSorting([]);
    setSortNotice(null);
    setColumnSizing({});
    setFocusIdx(0);
    anchorRef.current = null;
    restoredRow.current = false;
    // Focus is identified by the route's RowRef, never by a stale position: a new collection
    // starts unnavigated, so the automatic first-row focus never rewrites `row=`.
    userNavigated.current = false;
    // The selection belongs to one grid: another collection / stage / run starts empty (a
    // remount of the same grid — e.g. the layout switching to the drawer — keeps it).
    useGridLocalStore.getState().enterSelectionScope(`${runId ?? ""}|${listingKey}`);
    return cancelRange;
  }, [listingKey, runId, cancelRange]);
  // Server order / server path filter changed: positions mean other records now. Re-resolve the
  // focused row from the route's `row=` (locate= under a server sort), else fall back to row 0.
  const orderKey = serverSorted
    ? `${routeSort ? `${routeSort.key}:${routeSort.order}` : ""}|${q.trim()}`
    : "";
  const lastOrderKey = useRef(orderKey);
  useEffect(() => {
    if (lastOrderKey.current === orderKey) return;
    lastOrderKey.current = orderKey;
    userNavigated.current = false;
    restoredRow.current = false;
    anchorRef.current = null;
    cancelRange();
    setFocusIdx(0);
  }, [orderKey, cancelRange]);

  // A shared link without `cols=` gets the kind's stored promoted columns written into the URL.
  const { setCols, setSort } = route;
  useEffect(() => {
    if (!artifactKind || !fieldScope || isAnalysis || route.cols?.length) return;
    const stored = readStoredFieldColumns(fieldScope);
    // Only for the kind still on screen (a fast kind switch must not carry one kind's columns over).
    if (stored?.length && useGridLocalStore.getState().route.collection.kind === artifactKind)
      setCols(stored);
  }, [artifactKind, fieldScope, isAnalysis, route.cols, setCols]);
  const toggleField = useCallback(
    (key: string, on: boolean) => {
      if (!fieldScope) return;
      const next = toggleFieldCol(promotedCols, key, on);
      writeStoredFieldColumns(fieldScope, next);
      setCols(next);
      // A column hidden earlier through the checkbox list comes back when promoted again.
      if (on) setVisibility((prev) => ({ ...prev, [fieldColumnId(key)]: true }));
    },
    [fieldScope, promotedCols, setCols],
  );

  const needle = q.trim();
  const clientTextFilter = needle !== "" && cq.textFilterIsClientSide;
  const serverTextFilter = needle !== "" && !cq.textFilterIsClientSide;
  const clientSorting = !serverSorted && sorting.length > 0;
  const compactMode = clientTextFilter || clientSorting;

  const filtered = useMemo(
    () => (clientTextFilter ? cq.loadedRows.filter((row) => matchesFilter(row, needle)) : cq.loadedRows),
    [cq.loadedRows, needle, clientTextFilter],
  );

  // AXIOM preset: chip column first (pinned after the select cell), then the two-line title.
  const normalColumns = useMemo(() => {
    if (preset !== "axiom") return columns;
    const pinned = columns.find((c) => c.id === AXIOM_PINNED);
    const title = columns.find((c) => c.id === "title");
    const lead = [pinned, title].filter((c): c is ColumnSpec => Boolean(c));
    return [...lead, ...columns.filter((c) => !lead.includes(c))];
  }, [columns, preset]);

  // WHY: Keeping raw columns as hidden sort keys lets the draft preserve the analyst's filter and evidence order.
  const orderedColumns = useMemo(
    () => (reporting ? [...normalColumns, ...reportColumns] : normalColumns),
    [reporting, normalColumns, reportColumns],
  );

  // Responsive default layout (분석 기본 preset only): a default column with no value in any
  // loaded row goes (시각, 판정 … — review #9), so does one whose loaded rows all read the same
  // (X7: the column note above the table names that value), then the lowest-priority columns go
  // while their minimum widths exceed the grid width. 항목 (the first column) always stays.
  const widthPriority = useMemo(
    () => (!reporting && preset === "analysis" ? def.widthPriority?.(ref, columnTypes) : undefined),
    [preset, def, ref, columnTypes, reporting],
  );
  const loadedRows = cq.loadedRows;
  // Empty / uniform candidates: the priority list past 항목, else every shown column past the first.
  const autoCandidates = useMemo(() => {
    if (reporting || preset !== "analysis") return [];
    if (widthPriority) return widthPriority.slice(1);
    return orderedColumns
      .slice(1)
      .filter((c) => visibility[c.id] !== false)
      .map((c) => c.id);
  }, [preset, widthPriority, orderedColumns, visibility, reporting]);
  // A column the user filters or sorts by stays (review P2-2), like one shown explicitly.
  const autoKeep = useMemo(
    () =>
      autoHideKeep(
        pinnedColumns,
        columnFilters,
        sorting.map((item) => item.id),
      ),
    [pinnedColumns, columnFilters, sorting],
  );
  const emptyIds = useMemo(
    () => emptyColumnIds(orderedColumns, loadedRows, { candidates: autoCandidates, keep: autoKeep }),
    [autoCandidates, orderedColumns, loadedRows, autoKeep],
  );
  const uniformValues = useMemo(
    () => uniformColumns(orderedColumns, loadedRows, { candidates: autoCandidates, keep: autoKeep }),
    [autoCandidates, orderedColumns, loadedRows, autoKeep],
  );
  const autoHidden = useMemo(() => {
    const out = new Map<string, AutoHideReason>();
    for (const id of emptyIds) out.set(id, "empty");
    for (const id of uniformValues.keys()) out.set(id, "uniform");
    if (!widthPriority) return out;
    const shown = orderedColumns
      .filter((c) => visibility[c.id] !== false && !out.has(c.id))
      .map((c) => ({ id: c.id, min: columnSizing[c.id] ?? c.minWidth ?? c.width }));
    const hidden = priorityHiddenColumns(shown, {
      priority: widthPriority,
      available: paneWidth - SELECT_COL_WIDTH - HEAD_TOOLS_WIDTH,
      keep: pinnedColumns,
    });
    for (const id of hidden) out.set(id, "width");
    return out;
  }, [
    widthPriority,
    emptyIds,
    uniformValues,
    pinnedColumns,
    orderedColumns,
    visibility,
    columnSizing,
    paneWidth,
  ]);
  const tableVisibility = useMemo(() => {
    if (reporting) return Object.fromEntries(orderedColumns.map((c) => [c.id, c.id.startsWith("report:")]));
    if (autoHidden.size === 0) return visibility;
    const next = { ...visibility };
    for (const id of autoHidden.keys()) next[id] = false;
    return next;
  }, [visibility, autoHidden, reporting, orderedColumns]);
  // AXIOM's two-line titles need at least the roomy 32px row, and a shown label-over-value column
  // the stacked row; both are properties of the columns on screen, not a change of the global
  // density preference (review nit).
  const stackedShown = orderedColumns.some((c) => c.stacked && tableVisibility[c.id] !== false);
  const rowHeight = Math.max(
    DENSITY_ROW_HEIGHT[density],
    preset === "axiom" ? DENSITY_ROW_HEIGHT.comfortable : 0,
    stackedShown ? STACKED_ROW_HEIGHT : 0,
  );
  const toggleColumn = useCallback((id: string, visible: boolean) => {
    // Showing a column is explicit: it stays on screen however narrow the grid gets.
    setPinnedColumns((prev) => {
      if (prev.has(id) === visible) return prev;
      const next = new Set(prev);
      if (visible) next.add(id);
      else next.delete(id);
      return next;
    });
    setVisibility((prev) => ({ ...prev, [id]: visible }));
  }, []);

  const tableColumns = useMemo<LegacyColumnDef<GridRow>[]>(
    () =>
      orderedColumns.map((spec) => ({
        id: spec.id,
        header: spec.header,
        accessorFn: (row: GridRow) => spec.value(row),
        size: spec.width,
        minSize: spec.minWidth ?? 60,
        sortingFn: (a: RowValueReader, b: RowValueReader, id: string) =>
          spec.compare
            ? spec.compare(a.original, b.original)
            : compareValues(a.getValue(id) as CellValue, b.getValue(id) as CellValue),
      })),
    [orderedColumns],
  );

  const table = useLegacyTable<GridRow>({
    data: compactMode ? filtered : EMPTY_ROWS,
    columns: tableColumns,
    state: { sorting, columnVisibility: tableVisibility, columnSizing },
    onSortingChange: setSorting,
    onColumnVisibilityChange: setVisibility,
    onColumnSizingChange: setColumnSizing,
    columnResizeMode: "onChange",
    enableColumnResizing: true,
    getRowId: (row) => row.rowKey,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const visibleColumns = table.getVisibleLeafColumns();
  const specById = useMemo(() => new Map(orderedColumns.map((c) => [c.id, c])), [orderedColumns]);
  const headerNotes = useMemo(() => {
    const out = new Map<string, string>();
    for (const spec of columns) {
      const note = spec.headerNote?.(loadedRows);
      if (note) out.set(spec.id, note);
    }
    return out;
  }, [columns, loadedRows]);
  const specs = useMemo(
    () => visibleColumns.map((c) => specById.get(c.id)).filter((c): c is ColumnSpec => !!c),
    [visibleColumns, specById],
  );
  // 항목 flexes into the pane width. Too wide (분석 기본 preset): default-width columns give back
  // width down to their minimum, lowest priority first, before anything is cut at the pane edge;
  // a narrower grid hides default columns by priority (see autoHidden). Widths the user dragged
  // stay as dragged.
  const widths = useMemo(() => {
    const shrink = widthPriority
      ? [...widthPriority]
          .reverse()
          .map((id) => ({ index: visibleColumns.findIndex((c) => c.id === id), spec: specById.get(id) }))
          .filter(
            ({ index, spec }) =>
              index >= 0 && spec?.minWidth !== undefined && columnSizing[spec.id] === undefined,
          )
          .map(({ index, spec }) => ({ index, min: spec?.minWidth ?? 0 }))
      : [];
    return fitColumnWidths(
      visibleColumns.map((c) => c.getSize()),
      {
        grow: columnSizing.title === undefined ? specs.findIndex((s) => s.id === "title") : -1,
        available: paneWidth - SELECT_COL_WIDTH - HEAD_TOOLS_WIDTH,
        shrink,
      },
    );
  }, [visibleColumns, widthPriority, specById, columnSizing, specs, paneWidth]);
  // Publish the shown column ids (the meta tab's "기본 열에 이미 표시됩니다" checks them).
  const visibleSig = specs.map((s) => s.id).join("\n");
  useEffect(() => {
    const { setVisibleColumnIds } = useGridLocalStore.getState();
    setVisibleColumnIds(visibleSig ? visibleSig.split("\n") : []);
  }, [visibleSig]);
  useEffect(() => () => useGridLocalStore.getState().setVisibleColumnIds(null), []);
  // + room for the column-menu button over the header's right end (the last column scrolls clear of it).
  const totalWidth = SELECT_COL_WIDTH + widths.reduce((sum, w) => sum + w, 0) + HEAD_TOOLS_WIDTH;
  // Sticky columns: the first data column, plus the title after a pinned AXIOM chip column.
  const stickyCount = preset === "axiom" && specs[0]?.id === AXIOM_PINNED && specs.length > 1 ? 2 : 1;
  const lefts = useMemo(() => {
    const out: (number | undefined)[] = [];
    let stickyLeft = SELECT_COL_WIDTH;
    widths.forEach((w, i) => {
      out.push(i < stickyCount ? stickyLeft : undefined);
      stickyLeft += w;
    });
    return out;
  }, [widths, stickyCount]);
  const stickyWidth = widths.slice(0, stickyCount).reduce((sum, w) => sum + w, 0);

  const tableRowModel = compactMode ? table.getRowModel() : null;
  const displayRows = useMemo(
    () => (tableRowModel ? tableRowModel.rows.map((r) => r.original) : EMPTY_ROWS),
    [tableRowModel],
  );
  const sortState = cq.sortState;
  const sortBuilding = sortState?.status === "building";
  // While the server builds the sort index there are no rows to show (only the status line).
  const displayCount = sortBuilding ? 0 : compactMode ? displayRows.length : (cq.total ?? cq.loadedCount);
  const getDisplayRow = useCallback(
    (index: number): GridRow | undefined => (compactMode ? displayRows[index] : cq.getRow(index)),
    [compactMode, displayRows, cq.getRow],
  );

  // A verdict advance moves the cursor to a row by key; when the judged rows then leave the
  // filtered / status-sorted list the rows shift up, and the cursor follows its row (review P1-2)
  // until the analyst moves it.
  const followRef = useRef<{ key: string; index: number } | null>(null);
  if (followRef.current && followRef.current.index !== focusIdx) followRef.current = null;
  const rawFocus = displayCount === 0 ? -1 : Math.min(focusIdx, displayCount - 1);
  const clampedFocus = followRef.current
    ? followFocusKey(followRef.current.key, rawFocus, displayCount, getDisplayRow)
    : rawFocus;
  useEffect(() => {
    const follow = followRef.current;
    if (!follow || clampedFocus < 0 || clampedFocus === focusIdx) return;
    follow.index = clampedFocus;
    setFocusIdx(clampedFocus);
  }, [clampedFocus, focusIdx]);
  const focusIdxRef = useRef(clampedFocus);
  focusIdxRef.current = clampedFocus;

  // The extractor identity changes with the focused row so the virtualizer recomputes and keeps it mounted.
  const rangeExtractor = useCallback(
    (range: Range) => {
      const base = defaultRangeExtractor(range);
      if (clampedFocus >= 0 && !base.includes(clampedFocus))
        return [...base, clampedFocus].sort((a, b) => a - b);
      return base;
    },
    [clampedFocus],
  );

  const virtualizer = useVirtualizer({
    count: displayCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
    rangeExtractor,
    initialRect: { width: 1000, height: 600 },
  });
  // A new row height (density, AXIOM preset) drops the cached row sizes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: re-measure only when the height changes
  useEffect(() => {
    virtualizer.measure();
  }, [rowHeight]);
  const virtualItems = virtualizer.getVirtualItems();
  // `range` excludes the always-rendered focused row, so jumping (End) does not request every page in between.
  const firstVisible = virtualizer.range?.startIndex ?? 0;
  const lastVisible = virtualizer.range?.endIndex ?? 0;

  // Random-access mode: request the server pages the viewport covers (+ prefetch next).
  const { ensureRange, loadMore } = cq;
  useEffect(() => {
    if (!compactMode) ensureRange(firstVisible, lastVisible);
  }, [compactMode, ensureRange, firstVisible, lastVisible]);

  // Compact mode: near the end, after the user scrolled, pull the next page.
  useEffect(() => {
    if (!compactMode) return;
    const scrolled = (scrollRef.current?.scrollTop ?? 0) > 0;
    if (scrolled && lastVisible >= displayCount - 15 && cq.canLoadMore) {
      loadMore();
    }
  }, [compactMode, lastVisible, displayCount, cq.canLoadMore, loadMore]);

  const focusedRow = clampedFocus >= 0 ? getDisplayRow(clampedFocus) : undefined;
  const selectedKeys = selection.selectedKeys;

  // Rows by key for commands (selection may span pages and filters).
  const rowsByKey = useMemo(() => new Map(cq.loadedRows.map((r) => [r.rowKey, r])), [cq.loadedRows]);

  // Focused row -> store and viewer. Identity is published SYNCHRONOUSLY (never debounced) so a
  // mark pressed right after J/K applies to the new row; only the viewer's load may be debounced.
  const { setFocused } = selection;
  const { publish, publishFocusedRow } = viewer;
  const { setRow } = route;
  const lastPublished = useRef<GridRow | null>(null);
  const publishNow = useCallback(
    (row: GridRow) => {
      if (!runId) return;
      lastPublished.current = row;
      publishFocusedRow(row, buildViewerTarget(runId, row));
      setRow(row.ref);
    },
    [runId, publishFocusedRow, setRow],
  );
  useEffect(() => {
    if (!focusedRow || !userNavigated.current || !runId) {
      setFocused(focusedRow?.rowKey ?? null);
      // Automatic focus (first loaded row, deep-link restore): the viewer loads the row too.
      // No setRow here — the shell keeps the URL canonical until the analyst moves/selects.
      if (focusedRow && runId && lastPublished.current !== focusedRow) {
        lastPublished.current = focusedRow;
        publishFocusedRow(focusedRow, buildViewerTarget(runId, focusedRow));
      }
      return;
    }
    if (lastPublished.current !== focusedRow) publishNow(focusedRow);
  }, [focusedRow, runId, setFocused, publishNow, publishFocusedRow]);
  // WHY: A count over only the loaded source records is a lower bound, not the full filtered total.
  const positionMore = compactMode ? cq.canLoadMore : cq.total === null || cq.capped;
  useEffect(() => {
    useGridLocalStore
      .getState()
      .setListPosition(
        focusedRow && runId
          ? { runId, rowKey: focusedRow.rowKey, index: clampedFocus, count: displayCount, more: positionMore }
          : null,
      );
  }, [focusedRow, runId, clampedFocus, displayCount, positionMore]);
  useEffect(() => () => useGridLocalStore.getState().setListPosition(null), []);

  // Server-sorted deep link: the locator is the JSONL record_index, not the display position;
  // ask the server where that record sits in the sorted order (`locate=` → `sort.position`).
  const sortReady = cq.sortState?.status === "ready";
  const serverPath = serverSorted && !isTimeline && needle ? needle : undefined;
  const locateTarget =
    routeSort && artifactKind && route.rowRef?.collection === ref.id && route.rowRef.kind === rowKindOfGrid
      ? indexFromRef(route.rowRef)
      : null;
  // With a server path filter the sorted position of a record is not a page position: no locate.
  const locateKey =
    locateTarget !== null && routeSort && !serverPath
      ? `${runId}|${rowKindOfGrid}|${routeSort.key}:${routeSort.order}|${locateTarget}`
      : null;
  const [located, setLocated] = useState<{ key: string; position: number | null } | null>(null);
  const locateRow = def.locate;
  // biome-ignore lint/correctness/useExhaustiveDependencies: `ref` is identified by locateKey
  useEffect(() => {
    if (!locateKey || !sortReady || restoredRow.current || !runId || !artifactKind || !routeSort) return;
    if (locateTarget === null || located?.key === locateKey || !locateRow) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const attempt = (n: number) => {
      locateRow(runId, ref, routeSort, locateTarget, controller.signal)
        .then((result) => {
          if (controller.signal.aborted) return;
          // The index may be rebuilding (evicted, restarted server): ask again, bounded.
          if (result.status === "building" && n < LOCATE_MAX_TRIES) {
            timer = setTimeout(() => attempt(n + 1), SORT_POLL_MS);
            return;
          }
          setLocated({ key: locateKey, position: result.position });
        })
        .catch(() => {
          if (!controller.signal.aborted) setLocated({ key: locateKey, position: null });
        });
    };
    attempt(1);
    return () => {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [locateKey, sortReady, runId, artifactKind, routeSort, locateTarget, located, locateRow]);

  // Deep link: restore `row=` (focus + scroll) once, resolving the server page from the locator.
  useEffect(() => {
    const target = route.rowRef;
    if (!target || restoredRow.current || compactMode) return;
    if (routeSort && serverPath) {
      // Sorted + path-filtered: neither the locator nor locate= gives a display position; row 0.
      restoredRow.current = true;
      return;
    }
    let idx: number | null;
    if (locateKey) {
      if (located?.key !== locateKey) return; // waiting for the sorted position
      idx = located.position;
    } else {
      idx = indexFromRef(target);
      if (idx !== null && ref.id === "artifacts" && !ref.kind) {
        // WHY: a list over several artifact kinds repeats "/artifacts/<n>" once per kind, so a record's position is its kind's first position plus n; a filtered list has no such base and the loaded rows are matched by kind and locator.
        if (cq.isLoading) return;
        const start = target.kind ? cq.artifactKindStarts?.get(target.kind) : undefined;
        const loaded = cq.loadedRows.findIndex((row) => row.rowKey === rowKeyOf(target));
        idx = start !== undefined ? start + idx : loaded < 0 ? null : loaded;
      }
    }
    if (idx === null) {
      restoredRow.current = true;
      return;
    }
    ensureRange(idx, idx);
    const row = cq.getRow(idx);
    if (row && (row.ref.locator !== target.locator || row.ref.kind !== target.kind)) {
      // Path-filtered (unsorted) pages: the locator index is not the display position; leave focus alone.
      restoredRow.current = true;
      return;
    }
    if (row) {
      restoredRow.current = true;
      setFocusIdx(idx);
      virtualizer.scrollToIndex(idx, { align: "center" });
    }
  }, [
    route.rowRef,
    compactMode,
    ref.id,
    ref.kind,
    cq.isLoading,
    cq.artifactKindStarts,
    cq.loadedRows,
    ensureRange,
    cq.getRow,
    virtualizer,
    locateKey,
    located,
    routeSort,
    serverPath,
  ]);

  // Move DOM focus onto the focused row after keyboard navigation (rows are virtualized).
  const itemSignature = `${firstVisible}-${lastVisible}-${clampedFocus}-${focusedRow ? 1 : 0}`;
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the rendered window changes
  useEffect(() => {
    if (!wantDomFocus.current || clampedFocus < 0) return;
    const el = scrollRef.current?.querySelector<HTMLElement>(`[data-index="${clampedFocus}"]`);
    if (el) {
      el.focus({ preventScroll: true });
      wantDomFocus.current = false;
    }
  }, [itemSignature, displayCount]);

  const selectRaw = selection.select;
  // Every selection write other than the pending range's own drops that range.
  const setSelectionKeys = useCallback(
    (keys: string[]) => {
      cancelRange();
      selectRaw(keys);
    },
    [selectRaw, cancelRange],
  );
  const rangeKeys = useCallback(
    (from: number, to: number): string[] => {
      const keys: string[] = [];
      for (let i = Math.min(from, to); i <= Math.max(from, to); i += 1) {
        const row = getDisplayRow(i);
        if (row) keys.push(row.rowKey);
      }
      return keys;
    },
    [getDisplayRow],
  );

  const extendRange = useCallback(
    (anchor: number, end: number, base: string[] = []) => {
      anchorRef.current = anchor;
      const span = Math.abs(end - anchor) + 1;
      // Load what the range covers, up to a cap: Shift+End on a million rows must not queue
      // hundreds of page requests. The selection follows as the pages arrive.
      const loadable = Math.min(span, RANGE_LOAD_CAP_ROWS);
      const target = anchor + Math.sign(end - anchor) * (loadable - 1);
      const keys = rangeKeys(anchor, target);
      setSelectionKeys([...base, ...keys]);
      const owner = Symbol("range selection");
      pendingRange.current = {
        anchor,
        target,
        base,
        applied: useGridLocalStore.getState().selectedKeys,
        owner,
        complete: keys.length >= loadable,
      };
      ensureRange(Math.min(anchor, target), Math.max(anchor, target));
      // Keep the range explanation audible before BatchBar reports the loaded selection.
      if (loadable < span) {
        announce(`범위가 커서 ${loadable.toLocaleString("ko-KR")}행까지 불러와 선택합니다`, {
          hold: "range",
          politeOwner: owner,
        });
      } else if (keys.length < loadable) {
        announce(`범위 ${loadable.toLocaleString("ko-KR")}행의 목록을 불러오는 중입니다`, {
          hold: "range",
          politeOwner: owner,
        });
      }
    },
    [ensureRange, rangeKeys, setSelectionKeys],
  );

  const moveFocus = useCallback(
    (next: number, extend: boolean) => {
      if (displayCount === 0) return;
      const clamped = Math.max(0, Math.min(displayCount - 1, next));
      userNavigated.current = true;
      wantDomFocus.current = true;
      if (extend) {
        extendRange(anchorRef.current ?? focusIdxRef.current, clamped);
      }
      setFocusIdx(clamped);
      const nextRow = getDisplayRow(clamped);
      if (nextRow) publishNow(nextRow);
      if (!compactMode) ensureRange(clamped, clamped);
      virtualizer.scrollToIndex(clamped, { align: "auto" });
    },
    [displayCount, compactMode, ensureRange, extendRange, virtualizer, getDisplayRow, publishNow],
  );

  // WHY: batch verdict commands can replace the selection outside the grid, even after the last page arrives.
  useEffect(() => {
    if (pendingRange.current && pendingRange.current.applied !== selectedKeys) cancelRange();
  }, [selectedKeys, cancelRange]);

  // A Shift range that crossed unloaded pages is re-applied as each page arrives, so the
  // selection ends up covering the whole (capped) span instead of the first loaded page only.
  useEffect(() => {
    const pending = pendingRange.current;
    if (!pending || pending.complete) return;
    // A failed page means the span never completes; the selection changed means it is no longer wanted.
    if (cq.error || useGridLocalStore.getState().selectedKeys !== pending.applied) {
      cancelRange();
      return;
    }
    const span = Math.abs(pending.target - pending.anchor) + 1;
    const keys = rangeKeys(pending.anchor, pending.target);
    if (keys.length === 0) return;
    selectRaw([...pending.base, ...keys]);
    pending.applied = useGridLocalStore.getState().selectedKeys;
    pending.complete = keys.length >= span;
  }, [rangeKeys, selectRaw, cq.error, cancelRange]);

  const toggleAt = useCallback(
    (index: number, on?: boolean) => {
      const row = getDisplayRow(index);
      if (!row) return;
      const next = new Set(selectedKeys);
      const shouldSelect = on ?? !next.has(row.rowKey);
      if (shouldSelect) next.add(row.rowKey);
      else next.delete(row.rowKey);
      anchorRef.current = index;
      setSelectionKeys([...next]);
    },
    [getDisplayRow, selectedKeys, setSelectionKeys],
  );

  const openRow = useCallback(
    (row: GridRow, mode?: import("../../contracts/viewer").ViewerMode) => {
      if (!runId) return;
      publish(buildViewerTarget(runId, row, mode));
      setRow(row.ref);
      viewer.requestFocus();
    },
    [runId, publish, setRow, viewer],
  );

  const pageRows = Math.max(1, virtualItems.length > 4 ? lastVisible - firstVisible - 12 : 10);

  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const target = event.target as HTMLElement;
    if (target.closest("input, button, select, textarea")) return;
    const rowEl = target.closest<HTMLElement>("[data-index]");
    // Focus on the grid container (or its scroll area) rather than a row: act on the
    // current roving row, so J/K/Enter work right after navigation.
    const onContainer = !rowEl && target.closest('[role="grid"]') !== null;
    if (!rowEl && !onContainer) return;
    const index = rowEl ? Number(rowEl.dataset.index) : Math.max(clampedFocus, 0);
    if (!Number.isFinite(index)) return;
    if (onContainer) wantDomFocus.current = true;
    const mod = event.ctrlKey || event.metaKey;
    const key = event.key;
    const lower = key.length === 1 ? key.toLowerCase() : key;
    const handled = (fn: () => void) => {
      event.preventDefault();
      fn();
    };
    if (key === "ArrowDown" || (lower === "j" && !mod && !event.altKey)) {
      return handled(() => moveFocus(index + 1, event.shiftKey));
    }
    if (key === "ArrowUp" || (lower === "k" && !mod && !event.altKey)) {
      return handled(() => moveFocus(index - 1, event.shiftKey));
    }
    if (key === "Home") return handled(() => moveFocus(0, event.shiftKey));
    if (key === "End") return handled(() => moveFocus(displayCount - 1, event.shiftKey));
    if (key === "PageDown") return handled(() => moveFocus(index + pageRows, event.shiftKey));
    if (key === "PageUp") return handled(() => moveFocus(index - pageRows, event.shiftKey));
    if (key === " " || key === "Spacebar") {
      return handled(() => toggleAt(index));
    }
    if (key === "Enter") {
      const row = getDisplayRow(index);
      if (row) handled(() => openRow(row));
      return;
    }
    if (mod && lower === "a") {
      return handled(() => setSelectionKeys(rangeKeys(0, displayCount - 1)));
    }
    if (key === "Escape" && selectedKeys.size > 0) {
      return handled(() => setSelectionKeys([]));
    }
    if ((key === "F10" && event.shiftKey) || key === "ContextMenu") {
      const rect = target.closest<HTMLElement>("[data-index]")?.getBoundingClientRect();
      return handled(() => {
        setFocusIdx(index);
        setMenuRow(index);
        setMenuAnchor({ x: (rect?.left ?? 0) + SELECT_COL_WIDTH, y: rect?.bottom ?? 0 });
      });
    }
  };

  const onRowMouseDown = (event: ReactMouseEvent<HTMLDivElement>) => {
    const rowEl = (event.target as HTMLElement).closest<HTMLElement>("[data-index]");
    // In-cell links (cross-case 케이스) navigate on their own; they do not select the row.
    if (!rowEl || (event.target as HTMLElement).closest("input, button, a[href]")) return;
    const index = Number(rowEl.dataset.index);
    const row = getDisplayRow(index);
    if (!row || event.button !== 0) return;
    userNavigated.current = true;
    setFocusIdx(index);
    publishNow(row);
    if (event.shiftKey && anchorRef.current !== null) {
      extendRange(anchorRef.current, index, event.ctrlKey || event.metaKey ? [...selectedKeys] : []);
    } else if (event.ctrlKey || event.metaKey) {
      toggleAt(index);
    } else {
      // A plain click moves the cursor (and the viewer) only (F3): the checkbox, Space, Ctrl-click
      // and Shift-click are the selection gestures, so focusing a row never ticks its box.
      anchorRef.current = index;
    }
  };

  const onContextMenu = (event: ReactMouseEvent<HTMLDivElement>) => {
    const rowEl = (event.target as HTMLElement).closest<HTMLElement>("[data-index]");
    if (!rowEl) return;
    event.preventDefault();
    const index = Number(rowEl.dataset.index);
    const row = getDisplayRow(index);
    if (!row) return;
    userNavigated.current = true;
    setFocusIdx(index);
    // The menu acts on the selection when it holds this row, else on this row alone
    // (gridCommands menuRows): opening it never ticks the row's checkbox (F3).
    if (!selectedKeys.has(row.rowKey)) anchorRef.current = index;
    setMenuRow(index);
    setMenuAnchor({ x: event.clientX, y: event.clientY });
  };

  const menuOpenRow = useRef<number | null>(null);
  menuOpenRow.current = menuAnchor !== null ? menuRow : null;
  const onMenuButton = useCallback((index: number, target: HTMLElement) => {
    if (menuOpenRow.current === index) {
      // Same trigger again: toggle closed (aria-expanded true → false).
      setMenuAnchor(null);
      setMenuRow(null);
      return;
    }
    setFocusIdx(index);
    setMenuRow(index);
    const rect = target.getBoundingClientRect();
    setMenuAnchor({ x: rect.left, y: rect.bottom });
  }, []);

  const onToggleCheckbox = useCallback(
    (index: number, checked: boolean) => toggleAt(index, checked),
    [toggleAt],
  );

  // `/` focuses the filter (not while typing somewhere else).
  useEffect(() => {
    const onDocKey = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
      const t = event.target as HTMLElement | null;
      if (
        t &&
        (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)
      ) {
        return;
      }
      event.preventDefault();
      filterRef.current?.focus();
      filterRef.current?.select();
    };
    document.addEventListener("keydown", onDocKey);
    return () => document.removeEventListener("keydown", onDocKey);
  }, []);

  const selectedRows = useCallback(
    () => [...selectedKeys].map((key) => rowsByKey.get(key)).filter((r): r is GridRow => !!r),
    [selectedKeys, rowsByKey],
  );
  // Rows on screen: the filtered/sorted rows (compact mode) or every loaded page.
  const displayKeys = useMemo(
    () => (compactMode ? new Set(displayRows.map((r) => r.rowKey)) : null),
    [compactMode, displayRows],
  );
  const batch = batchBarState(
    selectedKeys,
    (key) => (displayKeys ? displayKeys.has(key) : rowsByKey.has(key)),
    tagPromptOpen,
  );

  const visibleForDraft = compactMode ? displayRows : loadedRows;
  const draft = useMemo(
    () => (reporting || ref.id === "review" ? draftSelection(visibleForDraft, selectedKeys) : null),
    [reporting, ref.id, visibleForDraft, selectedKeys],
  );
  const draftReason = cq.error
    ? "목록 오류 · 다시 불러오세요"
    : cq.isLoading || (ref.id === "review" && cq.isFetching) || sortBuilding || draftContext.isFetching
      ? "불러오는 중"
      : (draft?.reason ?? "");
  const exportDraft = async () => {
    if (!runId || !draft || draftReason) return draftReason || "선택을 확인하세요";
    if (pendingRange.current && !pendingRange.current.complete) return "범위 선택을 마친 뒤 다시 시도하세요";
    const name = csvFileName(runId, "report-draft", draft.rows.length);
    await requireCsvExport(runId);
    downloadCsv(name, draftCsv(draft.rows, reportColumns));
    return `초안 CSV 다운로드 요청: ${name}`;
  };

  const host: GridCommandHost = {
    reportDraft: reporting ? { reason: draftReason, download: exportDraft } : undefined,
    exportIssue: ref.id === "review" && selectedKeys.size ? draftReason : undefined,
    runId,
    collection: ref,
    getFocusedRow: () => focusedRow,
    getSelectedRows: selectedRows,
    openRow,
    setFilter: route.setQuery,
    navigate: route.navigate,
    patchRows: cq.patchRows,
    toast: toast.show,
    refetch: cq.refetch,
    showExtract: (result) => setExtracted({ runId, result }),
    openTagPrompt: () => setTagPromptOpen(true),
    runIsActive: false,
    // Uniform / empty columns hidden on screen still go to the CSV (review P2-1).
    getExportColumns: () =>
      exportColumnSpecs(
        table
          .getAllLeafColumns()
          .filter((c) => visibility[c.id] !== false)
          .map((c) => specById.get(c.id))
          .filter((c): c is ColumnSpec => !!c),
        new Set(specs.map((c) => c.id)),
        autoHidden,
      ),
    getSelectedCount: () => selectedKeys.size,
    getSelectedKeys: () => [...selectedKeys],
    moveFocus: (request) => {
      const target = rowFocusTarget(request, clampedFocus, displayCount, getDisplayRow);
      // The loaded end of a compact list with more pages is not the end of the list.
      if (target === "end") return compactMode && cq.canLoadMore ? "unloaded" : "end";
      if (target === "unloaded") return target;
      const key = getDisplayRow(target)?.rowKey;
      moveFocus(target, false);
      followRef.current = key ? { key, index: target } : null;
      // From the viewer (J / K, a verdict there): the row follows, DOM focus stays put.
      if (!request.domFocus) wantDomFocus.current = false;
      return "moved";
    },
    clearSelection: () => setSelectionKeys([]),
    setSelection: (keys) => setSelectionKeys(keys),
    isShown: (key) => (displayKeys ? displayKeys.has(key) : rowsByKey.has(key)),
  };
  useGridCommands(host);

  const context: CommandContext = {
    runId,
    collection: ref.id,
    selectedRowKeys: [...selectedKeys],
    focusedRowKey: focusedRow?.rowKey ?? null,
    viewerHasTarget: viewer.target !== null,
    runIsActive: false,
  };

  const returnToGrid = useCallback(() => {
    const el = scrollRef.current?.querySelector<HTMLElement>("[data-index][tabindex='0']");
    el?.focus();
  }, []);

  // One polite sentence per result of a query the analyst asked for (collection, filters, sort).
  // Background refetches (job polling, review overlays) that only change the count stay silent,
  // and the elapsed time is not part of the key.
  const filters = useFilterStore((s) => s.filters);
  const clockZone = hasClock(filters) ? zoneName(timezone) : null;
  const listingIdentity = JSON.stringify([runId, ref, q, route.search, filters, clockZone]);
  const querySig = JSON.stringify([listingIdentity, routeSort]);
  const sortOf = (spec: ColumnSpec): "ascending" | "descending" | "none" => {
    if (serverSorted) {
      if (!routeSort || !spec.sortKey || spec.sortKey !== routeSort.key) return "none";
      return routeSort.order === "desc" ? "descending" : "ascending";
    }
    const s = sorting.find((item) => item.id === spec.id);
    return s ? (s.desc ? "descending" : "ascending") : "none";
  };
  const sortReason = (spec: ColumnSpec): string | null => {
    if (reporting) return "원시 목록에서 정렬 순서를 바꿀 수 있습니다";
    if (!serverSorted) return null;
    if (!artifactKind && !isTimeline) return isAnalysis ? SORT_ANALYSIS_REASON : SORT_KIND_REASON;
    return spec.sortKey ? null : (spec.unsortableReason ?? SORT_COLUMN_REASON);
  };
  const reportSort = (spec: ColumnSpec, direction: "asc" | "desc") => {
    if (!runId) return;
    emit(
      gridSorted({
        runId,
        surface: surfaceOf(ref.id),
        columnKind:
          spec.compare || /time|date/i.test(spec.id) ? "time" : spec.align === "right" ? "number" : "text",
        direction,
        scope: serverSorted ? "server" : "loaded",
        loadedRows: cq.loadedCount,
        totalRows: cq.total,
      }),
    );
  };
  const cycleSort = (spec: ColumnSpec) => {
    if (reporting) return;
    const current = sortOf(spec);
    if (serverSorted && (sortReason(spec) || !spec.sortKey)) return;
    // The third click clears the sort: only an applied order is reported.
    if (current !== "descending") reportSort(spec, current === "none" ? "asc" : "desc");
    if (serverSorted) {
      if (!spec.sortKey) return;
      setSortNotice(null);
      setSort(
        current === "none"
          ? { key: spec.sortKey, order: "asc" }
          : current === "ascending"
            ? { key: spec.sortKey, order: "desc" }
            : undefined,
      );
      setFocusIdx(0);
      scrollRef.current?.scrollTo?.({ top: 0 });
      return;
    }
    const id = spec.id;
    setSorting(
      current === "none" ? [{ id, desc: false }] : current === "ascending" ? [{ id, desc: true }] : [],
    );
    setFocusIdx(0);
  };

  useEffect(() => {
    setSortNotice((notice) =>
      notice?.identity && notice.identity !== listingIdentity ? { ...notice, identity: null } : notice,
    );
  }, [listingIdentity]);

  // "unsupported": the server cannot sort this key: say why and drop the sort (never a silent page sort).
  useEffect(() => {
    if (sortState?.status !== "unsupported") return;
    setSortNotice({
      identity: listingIdentity,
      reason: sortState.reason ?? "서버가 이 열의 전체 정렬을 지원하지 않습니다.",
    });
    setSort(undefined);
  }, [listingIdentity, sortState, setSort]);

  const sortedSpec = routeSort ? columns.find((c) => c.sortKey === routeSort.key) : undefined;
  // A 409 survived the automatic retry: the server's own words go in the status line.
  const staleDetail =
    serverSorted && cq.error instanceof ApiError && cq.error.status === 409 ? cq.error.message : "";
  const { exactTotal: exactResultCount, sortStatusText } = useGridAnnouncement({
    identity: runId ? querySig : null,
    error: cq.error,
    result: clientTextFilter ? filteredCount(cq.result, cq.loadedRows.length, displayCount) : cq.result,
    backend: cq.backend,
    elapsedMs: cq.elapsedMs,
    fetchingFirstPage: cq.fetchingFirstPage,
    sort: serverSorted ? routeSort : undefined,
    sortState,
    sortLabel: sortedSpec?.header,
    refusal: serverSorted ? sortNotice : null,
    listingIdentity,
    staleDetail,
  });

  const resultCount = exactResultCount ?? (compactMode ? displayCount : (cq.result.count ?? displayCount));

  const lastToast = toast.toasts.at(-1);
  useEffect(() => {
    if (lastToast)
      announce(lastToast.message, { politeness: lastToast.tone === "error" ? "assertive" : "polite" });
  }, [lastToast]);

  // 유형(정확히) suggestions: the run's artifact types (`/tree` artifact_type_counts) + loaded rows.
  const typeSuggestions = useMemo(() => {
    if (ref.id !== "artifacts" || !filterRowShown) return [];
    const found = new Set<string>(treeTypes);
    for (const row of cq.loadedRows) if (row.artifactType) found.add(row.artifactType);
    return [...found].sort();
  }, [ref.id, filterRowShown, treeTypes, cq.loadedRows]);
  /** Header row (+ the column filter row when shown) precede the data rows in aria-rowindex. */
  const headRows = filterRowShown ? 2 : 1;
  const gridHeadHeight = HEADER_HEIGHT + (filterRowShown ? rowHeight + 4 : 0);
  const rowCountAria = exactResultCount === null ? -1 : exactResultCount + headRows;
  // Files NTFS columns: until an NTFS-meta analysis is joined the column note offers running it.
  const ntfsJoin = ref.id === "files" ? ntfsJoinOf(cq.pageMeta) : null;
  const hintsActive = ref.id === "files" && !cq.isLoading && ntfsJoin === null;
  // X7 / F27: what the auto-hidden uniform / empty columns said, kept in one line above the table.
  const columnNotes: HiddenColumnNote[] = [];
  for (const [id, reason] of autoHidden) {
    const spec = specById.get(id);
    if (!spec || reason === "width" || visibility[id] === false) continue;
    columnNotes.push(
      reason === "uniform"
        ? { id, header: spec.header, kind: "uniform", value: uniformValues.get(id) ?? "" }
        : { id, header: spec.header, kind: "empty" },
    );
  }
  const columnHint = hintsActive
    ? [...columnNotes.map((note) => specById.get(note.id)), ...specs].find((spec) => spec?.emptyHint)
        ?.emptyHint
    : undefined;
  const statusLines: { id: string; text: string }[] = [];
  if (cq.clientColumnFilters) {
    statusLines.push({
      id: "colfilter",
      text: `열 필터: ${formatCount(cq.total ?? 0)}건 / 불러온 ${formatCount(cq.loadedCount)}행 기준`,
    });
  } else if (cq.serverColumnFilters && cq.serverMatched !== undefined) {
    statusLines.push({
      id: "colfilter",
      text:
        cq.serverMatched === null
          ? `열 필터: ${formatCount(cq.loadedCount)}건 이상 (서버 필터, 계속 불러오는 중)`
          : `열 필터: ${formatCount(cq.serverMatched)}건 (서버 필터)`,
    });
  }
  if (ntfsJoin) {
    const analysis = (ntfsJoin.analysis_id ?? "").slice(0, 8);
    statusLines.push({
      id: "ntfs",
      // The join counts the current page only (backend `ntfs_join`): say so. A not-joined
      // status (too_large / no_volume_prefix / skipped) says why instead of "0행 일치".
      text: ntfsJoin.joined
        ? `NTFS 메타: 이 페이지 ${formatCount(ntfsJoin.matched)}/${formatCount(ntfsJoin.total)}행 일치 (분석 ${analysis})`
        : `NTFS 메타: 조인하지 않음 — ${ntfsJoin.reason} (분석 ${analysis})`,
    });
  }
  const currentPage = Math.min(cq.pageCount ?? 1, Math.floor(firstVisible / cq.pageSize) + 1);
  const filteredListing =
    filtersActive ||
    needle ||
    (ref.id === "search" && route.search) ||
    (ref.id === "review" && ref.status) ||
    (ref.id === "docs" && ref.category === DOCS_MATCHED);

  const emptyState: GridEmptyState = !runId
    ? {
        icon: "folder",
        text: "케이스를 먼저 선택하세요.",
        action: { command: "case.switch", label: "케이스 열기" },
      }
    : ref.id === "intake"
      ? { icon: "inbox", text: "접수 요약은 그리드가 아닌 요약 화면에서 확인합니다." }
      : ref.id === "search" && !(route.search && route.search.keywords.length > 0)
        ? { icon: "search", text: "검색어를 입력하면 결과가 여기에 표시됩니다." }
        : sortBuilding
          ? { icon: "clock", text: "전체 정렬 인덱스를 만드는 중입니다. 끝나면 정렬된 순서로 표시합니다." }
          : filteredListing && (!isAnalysis || ref.analysisId)
            ? {
                icon: "filter",
                text: clientTextFilter
                  ? "조건에 맞는 행이 없습니다. 불러온 행 안에서만 필터합니다."
                  : "조건에 맞는 행이 없습니다.",
                filtered: true,
              }
            : isAnalysis && ref.kind
              ? {
                  icon: "inbox",
                  text: "이 노드에는 결과가 없습니다.",
                  action: { command: runCommandId(ref.kind), label: "분석 실행" },
                }
              : compactMode
                ? { icon: "filter", text: "조건에 맞는 행이 없습니다. 불러온 행 안에서만 필터합니다." }
                : { icon: "inbox", text: def.emptyText ?? "이 노드에는 표시할 행이 없습니다." };

  const serverFiltering =
    cq.serverColumnFilters || storeTypes.length > 0 || Boolean(storePath) || serverTextFilter;
  const loadingMessage = serverFiltering
    ? "서버에서 조건에 맞는 행을 찾는 중입니다 … (큰 유형은 수 초 걸릴 수 있습니다)"
    : "목록을 불러오는 중입니다 …";

  // Stage toolbar (visual-polish S2): 검토 = review status + tag, 보고 = output kind; 탐색 = filter popover.
  const toolbarVariant: FilterBarVariant =
    ref.id === "review" ? "review" : ref.id === "outputs" ? "report" : "explore";
  // 종류 choices come from the UNFILTERED rows (useCollectionQuery → filter store typeOptions):
  // picking one kind must not make the others disappear from the menu (review B2-4).
  const typeOptions = useFilterStore((s) => s.typeOptions);
  const kindOptions = useMemo(
    () => (ref.id === "outputs" ? [...typeOptions].sort((a, b) => a.localeCompare(b, "ko")) : undefined),
    [ref.id, typeOptions],
  );

  // 특이사항 notices (U-F4): a flag filter on a run without a flag set says so (never an empty
  // grid without a reason); policy-dependent sources with no records read "부재 ≠ 미발생".
  const routeFlagsActive = useFilterStore((s) => Boolean(s.filters.flags?.length || s.filters.flagGrade));
  const flagNotices = useMemo(() => {
    const out: Array<{ id: string; text: string }> = [];
    if (ref.id !== "artifacts" || !runTree.data) return out;
    const unavailable = flagsUnavailableReason(runTree.data);
    if (routeFlagsActive && unavailable) out.push({ id: "missing", text: unavailable });
    // A partial flag set (some sources unreadable / corrupt flags skipped): say so on every
    // artifact grid, filtered or not — an empty 특이사항 cell may mean "not read".
    const partial = flagsPartialNotice(runTree.data);
    if (partial) out.push({ id: "partial", text: partial });
    if (routeFlagsActive || ref.kind === "eventlog") {
      for (const absent of policyAbsences(runTree.data)) {
        out.push({ id: `policy-${absent.id}`, text: `${absent.label}: ${absent.note}` });
      }
    }
    return out;
  }, [ref.id, ref.kind, runTree.data, routeFlagsActive]);

  // 채널 chip labels: the run's `/tree` channel groups (Korean labels of core/eventlog_channels.py).
  const channelGroupLabels = useMemo(() => {
    const groups = mergedKindNode(runTree.data, "eventlog")?.channel_groups;
    return groups?.length ? Object.fromEntries(groups.map((group) => [group.id, group.label])) : undefined;
  }, [runTree.data]);

  // 열 설정 overflow at the end of the 조건 줄 (U-F1): 열 선택 (+ catalogue auxiliary columns,
  // record fields) and the column-filter row; 열 구성 / 밀도 live in the 조건 panel.
  const auxIds = family ? auxColumnIds(family).filter((id) => columns.some((c) => c.id === id)) : [];
  const columnMenu = (
    <ColumnMenu
      preset={preset}
      columns={columns}
      visibility={visibility}
      onToggleColumn={toggleColumn}
      autoHidden={autoHidden}
      collectionLabel={def.label}
      auxColumns={
        family && auxIds.length
          ? {
              family: family.label,
              ids: auxIds,
              onToggleAll: (on) => {
                for (const id of auxIds) toggleColumn(id, on);
                announce(
                  on
                    ? `보조 열 ${auxIds.length}개를 추가했습니다.`
                    : `보조 열 ${auxIds.length}개를 뺐습니다.`,
                );
              },
            }
          : undefined
      }
      columnFilters={
        ref.id === "intake"
          ? undefined
          : {
              open: filterRowShown,
              count: columnFilters?.length ?? 0,
              onToggle: () => setFilterRowOpen((open) => !open),
            }
      }
      fieldPicker={
        artifactKind
          ? {
              rows: cq.loadedRows,
              columns: baseColumns,
              promoted: promotedKeys,
              onToggle: toggleField,
            }
          : undefined
      }
    />
  );
  const choosePreset = (next: GridPreset) => {
    setPreset(next);
    try {
      window.localStorage.setItem("rapidtriage.grid.preset", next);
    } catch {
      // Preset simply does not persist.
    }
  };

  return (
    <section
      className="grid-root"
      aria-label={`${def.label} 그리드`}
      data-density={density}
      data-preset={preset}
      data-batch={batch.visible ? "" : undefined}
      // Room under the last row: 52px for the one-line bar (review #2), more while an editor is open.
      style={
        batch.visible && batchHeight > 0
          ? ({ "--batch-reserve": `${Math.max(52, batchHeight + 14)}px` } as CSSProperties)
          : undefined
      }
    >
      {ref.id === "review" && (
        <div className="grid-colnote">
          원본 추출은 파일 전체를 복사합니다. 태그하지 않은 기록도 포함될 수 있습니다. 선택 행만 필요하면
          CSV를 사용하세요.
        </div>
      )}
      {reportable && runId && (
        <ReportStrip
          runId={runId}
          columns={reportColumns}
          focused={focusedRow}
          selectedRow={draft?.rows.length === 1 ? draft.rows[0] : undefined}
          selection={selectedKeys.size}
          reason={draftReason}
          filters={columnFilters?.length ?? 0}
          toggle={() => shell.patchRoute({ report: reporting ? undefined : true }, { replace: true })}
          download={() => {
            void exportDraft().then(
              (notice) => toast.show(notice, "info"),
              (error: unknown) =>
                toast.show(error instanceof Error ? error.message : "초안 CSV 다운로드 실패", "error"),
            );
          }}
        />
      )}
      <GridToolbar
        filterRef={filterRef}
        query={q}
        onQuery={route.setQuery}
        onReturnToGrid={returnToGrid}
        variant={toolbarVariant}
        reviewStatus={ref.id === "review" ? ref.status : undefined}
        onReviewStatus={(status) => route.navigate({ id: "review", ...(status ? { status } : {}) }, q)}
        kindOptions={kindOptions}
        display={reporting ? undefined : { preset, onPreset: choosePreset, density, onDensity: setDensity }}
        resultCount={runId ? { count: cq.isLoading ? null : resultCount, loading: cq.isLoading } : undefined}
        trailing={reporting ? undefined : columnMenu}
        channelGroupLabels={channelGroupLabels}
        extra={
          ref.id === "docs" ? (
            <DocsMatchedToggle
              on={ref.category === DOCS_MATCHED}
              onChange={(on) => route.navigate({ id: "docs", ...(on ? { category: DOCS_MATCHED } : {}) }, q)}
            />
          ) : undefined
        }
      />

      {serverSorted ? (
        <p className="grid-sortstatus" data-testid="grid-sort-status" hidden={!sortStatusText}>
          {sortStatusText}
          {sortBuilding && typeof sortState.progress === "number" ? (
            <progress aria-label="전체 정렬 인덱스 생성 진행률" value={sortState.progress} max={1} />
          ) : null}
        </p>
      ) : null}

      {statusLines.map((line) => (
        <p key={line.id} className="grid-sortstatus" data-testid={`grid-${line.id}-status`}>
          {line.text}
        </p>
      ))}

      {flagNotices.map((notice) => (
        <p key={notice.id} className="flag-grid-notice" role="note" data-testid={`grid-flag-${notice.id}`}>
          {notice.text}
        </p>
      ))}

      {cq.reviewMapError ? (
        <div className="grid-review-error" data-testid="grid-review-map-error">
          <ErrorState
            message={`검토 판정 상태를 불러오지 못했습니다. 판정 표시가 비어 있을 수 있습니다. (${cq.reviewMapError.message})`}
            onRetry={cq.refetchReviewMap}
          />
        </div>
      ) : null}

      {cq.error && displayCount > 0 ? (
        <div className="grid-error" role="alert">
          <span>목록을 불러오지 못했습니다. {cq.error.message}</span>
          <button type="button" className="grid-btn" onClick={cq.refetch}>
            다시 시도
          </button>
        </div>
      ) : null}

      <ColumnNote
        notes={columnNotes}
        scope={columnNoteScope(cq.loadedRows.length, cq.result.exact ? cq.total : null)}
        hint={columnHint}
        onShow={(id) => {
          toggleColumn(id, true);
          announce(`${specById.get(id)?.header ?? id} 열을 다시 표시했습니다.`);
        }}
      />

      <div className="grid-frame" style={{ "--grid-head-height": `${gridHeadHeight}px` } as CSSProperties}>
        <div
          ref={scrollRef}
          className="grid-scroll"
          role="grid"
          aria-label={`${def.label} 목록`}
          aria-rowcount={rowCountAria}
          aria-colcount={specs.length + 1}
          aria-multiselectable="true"
          aria-busy={cq.isLoading}
          // Keep scrollIntoView / focus reveal clear of the sticky header row and the sticky
          // select + first columns, so nothing scrolled "into view" lands underneath them.
          style={{
            scrollPaddingLeft: SELECT_COL_WIDTH + stickyWidth,
            scrollPaddingTop: gridHeadHeight,
          }}
          onKeyDown={onKeyDown}
          onMouseDown={onRowMouseDown}
          onContextMenu={onContextMenu}
        >
          <div className="grid-inner" style={{ width: totalWidth }}>
            <div role="rowgroup" className="grid-head">
              <div
                role="row"
                aria-rowindex={1}
                className="grid-row grid-header"
                style={{ height: HEADER_HEIGHT }}
              >
                <div
                  role="columnheader"
                  className="grid-cell grid-cell-select"
                  style={{ width: SELECT_COL_WIDTH }}
                >
                  <span className="sr-only">선택과 판정</span>
                </div>
                {visibleColumns.map((column, i) => {
                  const spec = specs[i];
                  if (!spec) return null;
                  const sort = sortOf(spec);
                  const reason = sortReason(spec);
                  // A time column names the display zone once here; its cells leave it out. A
                  // header note says what some cells are (수정 (KST, 사본 시각 포함), F27).
                  const note = headerNotes.get(spec.id);
                  const header = spec.zoneInHeader
                    ? `${spec.header} (${timeHeaderZone}${note ? `, ${note}` : ""})`
                    : note
                      ? `${spec.header} (${note})`
                      : spec.header;
                  // An empty column an analysis fills keeps its hint as the tooltip / description;
                  // the run button lives in the column note above the table (F27).
                  const hint = hintsActive ? spec.emptyHint : undefined;
                  const hintId = `${hintPrefix}-empty-${spec.id}`;
                  const describedBy =
                    [spec.sortHint ? `${hintPrefix}-${spec.id}` : "", hint ? hintId : ""]
                      .filter(Boolean)
                      .join(" ") || undefined;
                  return (
                    <div
                      key={column.id}
                      role="columnheader"
                      aria-sort={sort}
                      aria-label={hint ? header : undefined}
                      data-col={column.id}
                      className={`grid-cell grid-hcell${lefts[i] !== undefined ? " grid-cell-first" : ""}`}
                      style={{ width: widths[i], left: lefts[i] }}
                    >
                      <DisabledReason reason={reason}>
                        <button
                          type="button"
                          className="grid-sort"
                          aria-describedby={describedBy}
                          // The full header is always the tooltip (a narrow column truncates it, U-F8).
                          title={reason ? undefined : (spec.sortHint ?? hint?.text ?? header)}
                          onClick={() => cycleSort(spec)}
                        >
                          {header}
                          <span aria-hidden="true" className="grid-sort-mark">
                            {sort === "ascending" ? (
                              <Icon name="chevron-up" />
                            ) : sort === "descending" ? (
                              <Icon name="chevron-down" />
                            ) : null}
                          </span>
                        </button>
                      </DisabledReason>
                      {spec.sortHint ? (
                        <span id={`${hintPrefix}-${spec.id}`} hidden>
                          {spec.sortHint}
                        </span>
                      ) : null}
                      {hint ? (
                        <span id={hintId} hidden>
                          {hint.text}
                        </span>
                      ) : null}
                      <div
                        aria-hidden="true"
                        className="grid-resizer"
                        data-testid={`grid-resize-${column.id}`}
                        onMouseDown={
                          column.getCanResize()
                            ? (e) => {
                                e.stopPropagation();
                                const start = e.clientX;
                                const startSize = widths[i] ?? column.getSize();
                                const min = spec.minWidth ?? 60;
                                const move = (ev: MouseEvent) =>
                                  setColumnSizing((prev) => ({
                                    ...prev,
                                    [column.id]: Math.max(min, startSize + ev.clientX - start),
                                  }));
                                const up = () => {
                                  document.removeEventListener("mousemove", move);
                                  document.removeEventListener("mouseup", up);
                                };
                                document.addEventListener("mousemove", move);
                                document.addEventListener("mouseup", up);
                              }
                            : undefined
                        }
                      />
                    </div>
                  );
                })}
              </div>
              {filterRowShown ? (
                <ColumnFilterRow
                  specs={specs}
                  widths={widths}
                  lefts={lefts}
                  selectWidth={SELECT_COL_WIDTH}
                  height={rowHeight + 4}
                  rowIndex={2}
                  filters={columnFilters ?? []}
                  onChange={onColumnFilter}
                  suggestions={typeSuggestions.length ? { type: typeSuggestions } : undefined}
                />
              ) : null}
            </div>
            <div role="rowgroup" className="grid-body" style={{ height: virtualizer.getTotalSize() }}>
              {virtualItems.map((item) => {
                const row = getDisplayRow(item.index);
                return (
                  <RowView
                    key={row ? row.rowKey : `loading:${item.index}`}
                    row={row}
                    index={item.index}
                    top={item.start}
                    height={item.size}
                    selected={!!row && selectedKeys.has(row.rowKey)}
                    focused={item.index === clampedFocus}
                    specs={specs}
                    widths={widths}
                    lefts={lefts}
                    onMenuButton={onMenuButton}
                    menuOpen={menuAnchor !== null && menuRow === item.index}
                    menuId={menuId}
                    onToggle={onToggleCheckbox}
                    ariaRowOffset={headRows + 1}
                    headerZone={timeHeaderZone}
                  />
                );
              })}
            </div>
            {displayCount === 0 && cq.isLoading && runId ? (
              <div className="grid-skeleton-rows" data-testid="grid-loading" aria-hidden="true">
                {SKELETON_ROWS.map((n) => (
                  <div key={n} className="grid-skeleton-row" style={{ height: rowHeight }}>
                    <span className="grid-cell grid-cell-select" style={{ width: SELECT_COL_WIDTH }}>
                      <span className="grid-skeleton" />
                    </span>
                    {specs.map((spec, index) => (
                      <span className="grid-cell" key={spec.id} style={{ width: widths[index] }}>
                        <span className="grid-skeleton" />
                      </span>
                    ))}
                  </div>
                ))}
              </div>
            ) : null}
          </div>
          {cq.error && displayCount === 0 ? (
            <div className="grid-error-card" role="alert">
              <span className="grid-empty-icon" aria-hidden="true">
                <Icon name="alert" />
              </span>
              <p className="grid-empty-text">목록을 불러오지 못했습니다. {cq.error.message}</p>
              <button type="button" className="button" onClick={cq.refetch}>
                다시 시도
              </button>
            </div>
          ) : null}
        </div>
        {/* One state at a time (review #11): the error card replaces the empty state. */}
        {displayCount === 0 && !cq.isLoading && !cq.error ? (
          <GridEmpty state={emptyState} testId="grid-empty">
            {emptyState.filtered ? (
              <GridEmptyFilters
                collection={ref}
                columnLabel={(id) => specById.get(id)?.header ?? id}
                channelGroupLabels={channelGroupLabels}
                focusSearch={() => filterRef.current?.focus()}
              />
            ) : null}
          </GridEmpty>
        ) : null}
        {/* First page: what is loading and for how long, over the skeleton rows. */}
        {displayCount === 0 && cq.isLoading && runId && ref.id !== "search" ? (
          <WaitPanel
            className="floating grid-wait"
            label={serverFiltering ? "조건에 맞는 행 찾는 중…" : `${def.label} 목록 불러오는 중…`}
            testId="grid-wait"
          />
        ) : null}
        {/* The batch bar floats over the bottom of the grid: selecting never moves the rows. */}
        <BatchBar
          selectedCount={batch.count}
          visible={batch.visible}
          context={context}
          onDisabled={(reason) => toast.show(reason, "info")}
          onClear={() => setSelectionKeys([])}
          onTag={(tag) => void runBatch(host, "tag", tag)}
          tagPromptOpen={tagPromptOpen}
          onTagPromptChange={setTagPromptOpen}
          onNote={runId ? (note) => void runNote(host, note) : undefined}
          onHeight={setBatchHeight}
        />
      </div>

      <GridFooter
        page={currentPage}
        pageCount={cq.pageCount}
        total={exactResultCount}
        shown={displayCount}
        backend={cq.backend}
        elapsedMs={cq.elapsedMs}
        truncated={cq.truncated}
        filtering={needle !== ""}
        serverTextFilter={serverTextFilter}
        sorting={clientSorting}
        loadedCount={cq.loadedCount}
        canLoadMore={compactMode && cq.canLoadMore}
        scanned={cq.scanned}
        onLoadMore={loadMore}
        loading={cq.isFetching}
        loadingText={displayCount === 0 && cq.isLoading ? loadingMessage : undefined}
        scope={cq.category ? categoryScopeText(cq.category) : undefined}
      />
      {extractResult ? (
        <section className="grid-extract" role="status" aria-label="추출 결과">
          <strong>
            추출 {formatCount(extractResult.summary.extracted_count)}건 / 선택{" "}
            {formatCount(extractResult.summary.selected_count)}건
            {extractResult.summary.skipped_count > 0
              ? ` · 건너뜀 ${formatCount(extractResult.summary.skipped_count)}건`
              : ""}
          </strong>
          {extractResult.skipped.slice(0, 3).map((item) => (
            <span key={item.original_path} className="grid-note">
              {item.original_path}: {item.reason}
            </span>
          ))}
          <button
            type="button"
            className="grid-btn"
            disabled={extractResult.summary.extracted_count === 0}
            onClick={() => {
              downloadFile(extractResult.download_url, `${extractResult.name}.zip`).catch((error: unknown) =>
                toast.show(
                  `내려받기에 실패했습니다. ${error instanceof Error ? error.message : ""}`,
                  "error",
                ),
              );
            }}
          >
            ZIP 내려받기
          </button>
          <button type="button" className="grid-btn grid-btn-quiet" onClick={() => setExtracted(null)}>
            닫기
          </button>
        </section>
      ) : null}
      <RowMenu
        id={menuId}
        anchor={menuAnchor}
        context={context}
        onClose={() => {
          setMenuAnchor(null);
          setMenuRow(null);
          returnToGrid();
        }}
        onDisabled={(reason) => toast.show(reason, "info")}
      />
    </section>
  );
}
