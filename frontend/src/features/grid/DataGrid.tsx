// biome-ignore-all lint/a11y/useSemanticElements: virtualized ARIA grid; rows are positioned divs, not a <table>
// biome-ignore-all lint/a11y/useFocusableInteractive: roving tabindex; only the focused row is focusable by design

import { useQuery } from "@tanstack/react-query";
import { type CSSProperties, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { announce } from "../../a11y";
import { ApiError, downloadFile } from "../../api/client";
import { docsCategory, docsScope } from "../../api/collections";
import type { RunExtractResult } from "../../api/extract";
import { getRunTree } from "../../api/runs";
import { WaitPanel } from "../../components/WaitPanel";
import { type CollectionRef, type GridRow, sortsAcrossKinds } from "../../contracts/collection";
import type { CommandContext } from "../../contracts/command";
import { storedText } from "../../state/evidenceView";
import { useRoute as useShellRoute, useTimezone } from "../../state/hooks";
import { rowKeyOf } from "../../state/slices/selection";
import { readStored, writeStored } from "../../state/storage";
import { zoneName, zoneShort } from "../../utils/time";
import { setColumnFilter } from "../filters/columnFilters";
import type { FilterBarVariant } from "../filters/FilterBar";
import { hasActiveFilters } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { hasClock } from "../filters/rowConditions";
import { noteKindTypeCounts, useCatalog } from "../flags/catalog";
import { cursorChosen, cursorResting, noteListState, useJudgeCursor } from "../review/judgeCursor";
import { mergedKindNode } from "../tree/model";
import { ErrorState } from "../views/ViewState";
import { toast, useDensity, useGridLocalStore, useRoute, useSelection, useViewerTarget } from "./adapter";
import { BatchBar, batchBarState } from "./BatchBar";
import { ColumnFilterRow } from "./ColumnFilterRow";
import { ColumnNote, columnNoteScope } from "./ColumnNote";
import { collectionDef, lockedColumnId, presetColumnIds } from "./columns";
import { artifactColumnTypes, artifactTypeFamily } from "./columns/artifacts";
import { auxColumnIds } from "./columns/families";
import { colsToKeys, effectiveFieldCols } from "./columns/fieldColumns";
import { ntfsJoinOf } from "./columns/files";
import { MAIL_DEFAULT_SORT, mailsOnly } from "./columns/mail";
import { type CursorRow, noteRowPlace, useAddressRow, useFocusAfterTravel, useLostCursor } from "./cursorRow";
import { GridEmpty, GridEmptyFilters } from "./GridEmpty";
import { GridHeader } from "./GridHeader";
import { GridNotices } from "./GridNotices";
import { GridSkeletonRows, RowView } from "./GridRowView";
import { ColumnMenu, DocsMatchedToggle, GridFooter, GridToolbar } from "./GridToolbar";
import {
  buildViewerTarget,
  type GridCommandHost,
  rowFocusTarget,
  runBatch,
  runNote,
  useGridCommands,
} from "./gridCommands";
import {
  type ColumnSizingState,
  HEADER_HEIGHT,
  SELECT_COL_WIDTH,
  type SortingState,
  type VisibilityState,
} from "./gridMetrics";
import { gridRowEvents } from "./gridRowEvents";
import { gridEmptyState, gridStatusLines, hiddenColumnNotes } from "./gridStatus";
import { exportColumnSpecs, formatCount, matchesFilter } from "./gridUtils";
import { headerSorting } from "./headerSort";
import { ReportStrip } from "./ReportStrip";
import { RowMenu } from "./RowMenu";
import { type ColumnSpec, DENSITY_ROW_HEIGHT, type GridPreset, STACKED_ROW_HEIGHT } from "./types";
import { useAutoHiddenColumns } from "./useAutoHiddenColumns";
import { artifactTypesOfTree, categoryScopeText, PAGE_SIZE, useCollectionQuery } from "./useCollectionQuery";
import { useFieldColumnRoute } from "./useFieldColumnRoute";
import { useFocusedRowPublishing } from "./useFocusedRowPublishing";
import { filteredCount, useGridAnnouncement } from "./useGridAnnouncement";
import { useGridColumnModel } from "./useGridColumnModel";
import { useGridTable } from "./useGridTable";
import { useGridWindow } from "./useGridWindow";
import { usePendingRange, useRangeSelection } from "./useRangeSelection";
import { useDraftExport, useReportColumns } from "./useReportDraft";
import { useRowMenuState } from "./useRowMenuState";
import { useRowRestore } from "./useRowRestore";
import { useRunTreeNotices } from "./useRunTreeNotices";
import { useSlashFocus } from "./useSlashFocus";
import "./grid.css";
import "./gridStates.css";
import "./gridColumns.css";

const EMPTY_ROWS: GridRow[] = [];
const PRESET_KEY = "rapidtriage.grid.preset";
const PRESETS: readonly GridPreset[] = ["analysis", "compact", "source", "axiom"];

export interface DataGridProps {
  /** Overrides the route's run id (tests, embedding). */
  runId?: string | null;
  /** Overrides the route's collection. */
  collection?: CollectionRef;
  /** Initial column preset. */
  initialPreset?: GridPreset;
}

function readPreset(fallback: GridPreset): GridPreset {
  return PRESETS.find((preset) => preset === readStored(PRESET_KEY)) ?? fallback;
}

function extractSentence({ summary }: RunExtractResult): string {
  const skipped = summary.skipped_count > 0 ? ` · 건너뜀 ${formatCount(summary.skipped_count)}건` : "";
  return `추출 ${formatCount(summary.extracted_count)}건 / 선택 ${formatCount(summary.selected_count)}건${skipped}`;
}

function visibilityFor(columns: ColumnSpec[], preset: GridPreset): VisibilityState {
  const visible = new Set(presetColumnIds(columns, preset));
  const locked = lockedColumnId(columns);
  return Object.fromEntries(columns.map((c) => [c.id, c.id === locked || visible.has(c.id)]));
}

export function DataGrid(props: DataGridProps = {}) {
  const route = useRoute();
  const runId = props.runId !== undefined ? props.runId : route.runId;
  // Time headers name the display zone once ("시각 (KST)"); a zone change renames them.
  const { timezone } = useTimezone();
  const timeHeaderZone = zoneShort(timezone, new Date());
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
  const { reportable, reporting, reportColumns, draftContext } = useReportColumns(
    runId,
    ref,
    catalog,
    shell.route.report,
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
  const [sortNotice, setSortNotice] = useState<{ identity: string | null; reason: string } | null>(null);
  const [kindCountsRev, setKindCountsRev] = useState(0);
  useEffect(() => {
    if (ref.id === "artifacts" && ref.kind && noteKindTypeCounts(ref.kind, kindTypeCounts)) {
      setKindCountsRev((n) => n + 1);
    }
  }, [ref.id, ref.kind, kindTypeCounts]);
  // Analysis rows (R3 §3.3): the node's `f:source` server filter (타임스탬프 불일치, $LogFile), the
  // carve job, or the loaded rows' one artifact-type family picks catalogue columns too.
  const columnFilters = useFilterStore((s) => s.filters.columns);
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
  const defaultSort =
    ref.id === "artifacts" &&
    (artifactKind || sortsAcrossKinds(ref)) &&
    mailsOnly(filterTypes) &&
    !sortNotice?.identity
      ? MAIL_DEFAULT_SORT
      : undefined;
  const chosenSort = artifactKind || isTimeline || sortsAcrossKinds(ref) ? route.sort : undefined;
  const routeSort = chosenSort ?? defaultSort;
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
      text: storedText(q) || undefined,
      search: route.search,
      sort: routeSort,
      reviewReport: reporting && ref.id === "review",
    },
    { runId, typeOptions: treeTypes },
  );
  const loadedRows = cq.loadedRows;
  const { family, familyId, baseColumns, columns } = useGridColumnModel({
    def,
    ref,
    columnTypes,
    typeFamily,
    catalogVersion: catalog.version,
    kindCountsRev,
    routeColumnFilters: columnFilters,
    loadedRows,
    promotedKeys,
  });
  const { density, setDensity } = useDensity();
  const selection = useSelection();
  const viewer = useViewerTarget();

  const [preset, setPreset] = useState<GridPreset>(() => readPreset(props.initialPreset ?? "analysis"));
  const [visibility, setVisibility] = useState<VisibilityState>(() => visibilityFor(baseColumns, preset));
  const [sorting, setSorting] = useState<SortingState>([]);
  const storePath = useFilterStore((s) => s.filters.path);
  const filtersActive = useFilterStore((s) => hasActiveFilters(s.filters));
  const patchFilters = useFilterStore((s) => s.patchFilters);
  const [filterRowOpen, setFilterRowOpen] = useState(() => (columnFilters?.length ?? 0) > 0);
  const filterRowShown = !reporting && filterRowOpen && ref.id !== "intake";
  const onColumnFilter = (col: string, op: "<" | ">" | ":", value: string) => {
    const current = useFilterStore.getState().filters.columns ?? [];
    patchFilters({ columns: setColumnFilter(current, col, op, value) });
  };
  const [columnSizing, setColumnSizing] = useState<ColumnSizingState>({});
  /** Default columns the user showed explicitly: never hidden for width / missing values. */
  const [pinnedColumns, setPinnedColumns] = useState<ReadonlySet<string>>(() => new Set());
  const [focusIdx, setFocusIdx] = useState(0);
  const cursorRef = useRef<CursorRow | null>(null);
  const addressPending = useRef<string | null>(null);
  const listRef = useRef<{ rowAt: (index: number) => GridRow | undefined; listing: string }>({
    rowAt: () => undefined,
    listing: "",
  });
  const chooseRow = useCallback((index: number) => {
    const { rowAt, listing } = listRef.current;
    const row = rowAt(index);
    const key = row?.rowKey ?? null;
    if (row) noteRowPlace(listing, row, index);
    cursorRef.current = { key, index, listing, auto: false };
    // WHY: until this row loads the viewer shows another one; a verdict must wait for it.
    cursorChosen(key !== null);
    addressPending.current = null;
    setFocusIdx(index);
  }, []);
  const anchorRef = useRef<number | null>(null);
  const userNavigated = useRef(false);
  const restoreCursor = useCallback((index: number, key: string) => {
    // WHY: Shift+J after 뒤로 picks evidence rows from the row that is highlighted now; a range already begun keeps its start.
    if (!userNavigated.current) anchorRef.current = index;
    cursorRef.current = { key, index, listing: listRef.current.listing, auto: false };
    setFocusIdx(index);
  }, []);
  const { menuAnchor, menuRow, menuId, openMenu, closeMenu, onMenuButton } = useRowMenuState(chooseRow);
  const [tagPromptOpen, setTagPromptOpen] = useState(false);
  const ticksAside = useRef<{ row: string; ticks: string[] } | null>(null);
  const [extractResult, setExtractResult] = useState<RunExtractResult | null>(null);
  useEffect(() => {
    if (extractResult) announce(extractSentence(extractResult));
  }, [extractResult]);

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
  const listFilters = useFilterStore((s) => s.filters);
  const wantDomFocus = useRef(false);
  const restoredRow = useRef(false);
  const { pendingRange, cancelRange } = usePendingRange();

  // Preset / collection change resets the column model and view state.
  const collectionKey = `${ref.id}:${ref.kind ?? ""}:${ref.status ?? ""}:${ref.category ?? ""}:${ref.analysisId ?? ""}`;
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset only when the collection or preset changes
  useEffect(() => {
    setVisibility(visibilityFor(columns, preset));
    setPinnedColumns(new Set());
  }, [collectionKey, preset, typeFamily, familyId, catalog]);
  // 파일 시스템 탐색기: another folder is another listing (focus / selection), same columns.
  const listingKey = `${collectionKey}:${ref.dir ?? ""}:${ref.recursive ? "r" : ""}:${ref.special ?? ""}`;
  const addressRow = useRef(route.rowRef);
  addressRow.current = route.rowRef;
  const listed = useRef(ref);
  listed.current = ref;
  // Reset only when the collection (or the explorer folder) changes.
  useEffect(() => {
    setSorting([]);
    setSortNotice(null);
    setColumnSizing({});
    setFocusIdx(0);
    // WHY: the address names an evidence row: while this list does not show it, no other row stands in for it.
    const named = addressRow.current;
    cursorRef.current =
      named?.collection === listed.current.id && (!listed.current.kind || named.kind === listed.current.kind)
        ? { key: rowKeyOf(named), index: 0, listing: "", auto: false }
        : null;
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

  const { setSort } = route;
  const toggleField = useFieldColumnRoute({
    artifactKind,
    fieldScope,
    isAnalysis,
    cols: route.cols,
    setCols: route.setCols,
    promotedCols,
    setVisibility,
  });

  const needle = q.trim();
  const clientTextFilter = needle !== "" && cq.textFilterIsClientSide;
  const serverTextFilter = needle !== "" && !cq.textFilterIsClientSide;
  const clientSorting = !serverSorted && sorting.length > 0;
  const compactMode = clientTextFilter || clientSorting;

  const filtered = useMemo(
    () => (clientTextFilter ? cq.loadedRows.filter((row) => matchesFilter(row, needle)) : cq.loadedRows),
    [cq.loadedRows, needle, clientTextFilter],
  );

  const { orderedColumns, widthPriority, uniformValues, autoHidden, tableVisibility } = useAutoHiddenColumns({
    def,
    ref,
    columnTypes,
    columns,
    preset,
    reporting,
    reportColumns,
    loadedRows,
    visibility,
    pinnedColumns,
    columnFilters,
    sorting,
    serverSortKey: serverSorted ? routeSort?.key : undefined,
    columnSizing,
    paneWidth,
  });
  // AXIOM's two-line titles need at least the roomy 32px row, and a shown label-over-value column
  // the stacked row; both are properties of the columns on screen, not a change of the global
  // density preference (review nit).
  const stackedShown = orderedColumns.some((c) => c.stacked && tableVisibility[c.id] !== false);
  const rowHeight = Math.max(
    DENSITY_ROW_HEIGHT[density],
    preset === "axiom" ? DENSITY_ROW_HEIGHT.comfortable : 0,
    stackedShown ? STACKED_ROW_HEIGHT : 0,
  );
  const toggleColumn = (id: string, visible: boolean) => {
    // Showing a column is explicit: it stays on screen however narrow the grid gets.
    setPinnedColumns((prev) => {
      if (prev.has(id) === visible) return prev;
      const next = new Set(prev);
      if (visible) next.add(id);
      else next.delete(id);
      return next;
    });
    setVisibility((prev) => ({ ...prev, [id]: visible }));
  };

  const { table, visibleColumns, specById, headerNotes, specs, widths, totalWidth, lefts, stickyWidth } =
    useGridTable({
      columns,
      orderedColumns,
      widthPriority,
      tableVisibility,
      setVisibility,
      sorting,
      setSorting,
      columnSizing,
      setColumnSizing,
      data: compactMode ? filtered : EMPTY_ROWS,
      loadedRows,
      paneWidth,
      preset,
    });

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

  const listing = JSON.stringify([runId, listingKey, q, route.search, routeSort, sorting, listFilters]);
  listRef.current = { rowAt: getDisplayRow, listing };
  const { lost, clampedFocus, virtualizer, virtualItems, firstVisible, lastVisible } = useGridWindow({
    cq,
    compactMode,
    displayCount,
    getDisplayRow,
    focusIdx,
    setFocusIdx,
    rowHeight,
    scrollRef,
    cursorRef,
    anchorRef,
    listing,
  });

  const focusedRow = lost ? undefined : getDisplayRow(clampedFocus);
  const selectedKeys = selection.selectedKeys;

  // Rows by key for commands (selection may span pages and filters).
  const rowsByKey = useMemo(() => new Map(cq.loadedRows.map((r) => [r.rowKey, r])), [cq.loadedRows]);

  const { setFocused } = selection;
  const { publish, publishFocusedRow } = viewer;
  const { setRow } = route;
  // WHY: runs before the list publishes its cursor row, or it would put the evidence row before the address back.
  useAddressRow({
    rowRef: route.rowRef,
    listed: (named) =>
      ref.id === "search" ||
      (named.collection === ref.id && (!rowKindOfGrid || named.kind === rowKindOfGrid)),
    list: { displayCount, getDisplayRow },
    listing,
    ensureRange: cq.ensureRange,
    near: clampedFocus,
    cursorRef,
    addressPending,
    restoredRow,
    restoreCursor: (index, key) => {
      // WHY: a screen reader names the evidence row the cursor went to, when the list has the keyboard.
      if (scrollRef.current?.contains(document.activeElement)) wantDomFocus.current = true;
      restoreCursor(index, key);
      anchorRef.current = index;
    },
    scrollTo: virtualizer.scrollToIndex,
  });
  const publishNow = useFocusedRowPublishing({
    cq,
    runId,
    focusedRow,
    clampedFocus,
    displayCount,
    compactMode,
    userNavigated,
    cursorRef,
    addressPending,
    setFocused,
    publishFocusedRow,
    setRow,
  });

  useRowRestore({
    cq,
    def,
    runId,
    ref,
    rowRef: route.rowRef,
    artifactKind,
    rowKindOfGrid,
    routeSort,
    serverPath: serverSorted && !isTimeline && needle ? needle : undefined,
    compactMode,
    restoredRow,
    restoreCursor,
    virtualizer,
  });
  useLostCursor(lost, listing, focusedRow, cursorRef);
  useFocusAfterTravel(scrollRef, wantDomFocus, cursorRef, ref.id, clampedFocus, focusedRow);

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

  const { setSelectionKeys, rangeKeys, moveFocus, toggleAt } = useRangeSelection({
    cq,
    selectRaw: selection.select,
    selectedKeys,
    pendingRange,
    cancelRange,
    anchorRef,
    clampedFocus,
    userNavigated,
    wantDomFocus,
    displayCount,
    compactMode,
    getDisplayRow,
    chooseRow,
    publishNow,
    virtualizer,
  });

  const openRow = (row: GridRow, mode?: import("../../contracts/viewer").ViewerMode) => {
    if (!runId) return;
    publish(buildViewerTarget(runId, row, mode));
    setRow(row.ref);
    viewer.requestFocus();
  };

  const pageRows = Math.max(1, virtualItems.length > 4 ? lastVisible - firstVisible - 12 : 10);

  const { onKeyDown, onRowMouseDown, onContextMenu } = gridRowEvents({
    displayCount,
    pageRows,
    clampedFocus,
    cursorLost: lost,
    selectedKeys,
    anchorRef,
    userNavigated,
    wantDomFocus,
    getDisplayRow,
    rangeKeys,
    setSelectionKeys,
    chooseRow,
    moveFocus,
    toggleAt,
    openRow,
    publishNow,
    openMenu,
  });

  useSlashFocus(filterRef);

  const selectedRows = () =>
    [...selectedKeys].map((key) => rowsByKey.get(key)).filter((r): r is GridRow => !!r);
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

  const { draft, draftReason, exportDraft } = useDraftExport({
    cq,
    runId,
    ref,
    reporting,
    reportColumns,
    draftContext,
    sortBuilding,
    rows: compactMode ? displayRows : loadedRows,
    selectedKeys,
    pendingRange,
  });

  // WHY: the examiner's ticks name the evidence rows of the next verdict; tagging another row must not change them.
  const changeTagPrompt = (open: boolean) => {
    setTagPromptOpen(open);
    const aside = ticksAside.current;
    if (open || !aside) return;
    ticksAside.current = null;
    const grid = useGridLocalStore.getState();
    if (grid.selectedKeys.size === 1 && grid.selectedKeys.has(aside.row)) grid.release(aside.ticks);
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
    showExtract: setExtractResult,
    openTagPrompt: (row) => {
      ticksAside.current = row ? { row, ticks: [...selectedKeys] } : null;
      if (row) setSelectionKeys([row]);
      setTagPromptOpen(true);
    },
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
      const target =
        lost && request.step && displayCount > 0
          ? 0
          : rowFocusTarget(request, clampedFocus, displayCount, getDisplayRow);
      // The loaded end of a compact list with more pages is not the end of the list.
      if (target === "end") return compactMode && cq.canLoadMore ? "unloaded" : "end";
      if (target === "unloaded") return target;
      moveFocus(target, false);
      // From the viewer (J / K, a verdict there): the row follows, DOM focus stays put.
      if (!request.domFocus) wantDomFocus.current = false;
      return "moved";
    },
    judged: (keys) => {
      const done = new Set(keys);
      const cursor = cursorRef.current;
      if (!cursor?.key || !done.has(cursor.key)) return;
      let next = clampedFocus + 1;
      while (done.has(getDisplayRow(next)?.rowKey ?? "")) next += 1;
      cursorRef.current = { ...cursor, auto: false, listing, next: getDisplayRow(next)?.rowKey };
    },
    clearSelection: () => setSelectionKeys([]),
    setSelection: (keys) => setSelectionKeys(keys),
    isShown: (key) => (displayKeys ? displayKeys.has(key) : rowsByKey.has(key)),
  };
  useGridCommands(host);
  const resting = useJudgeCursor(cursorResting);
  const shownSelected = [...selectedKeys].filter((key) => host.isShown?.(key)).length;
  useEffect(
    () => noteListState(`${lost}|${focusedRow?.rowKey ?? ""}|${shownSelected}|${selectedKeys.size}`),
    [lost, focusedRow, shownSelected, selectedKeys],
  );

  const context: CommandContext = {
    runId,
    collection: ref.id,
    selectedRowKeys: [...selectedKeys],
    focusedRowKey: focusedRow?.rowKey ?? null,
    viewerHasTarget: viewer.target !== null,
    runIsActive: false,
  };

  const returnToGrid = () => {
    const el = scrollRef.current?.querySelector<HTMLElement>("[data-index][tabindex='0']");
    el?.focus();
  };

  // One polite sentence per result of a query the analyst asked for (collection, filters, sort).
  // Background refetches (job polling, review overlays) that only change the count stay silent,
  // and the elapsed time is not part of the key.
  const filters = useFilterStore((s) => s.filters);
  const clockZone = hasClock(filters) ? zoneName(timezone) : null;
  const listingIdentity = JSON.stringify([runId, ref, q, route.search, filters, clockZone]);
  const querySig = JSON.stringify([listingIdentity, routeSort]);
  const { sortOf, sortReason, cycleSort } = headerSorting({
    cq,
    runId,
    ref,
    reporting,
    serverSorted,
    artifactKind,
    routeSort,
    setSort,
    clearSortNotice: () => setSortNotice(null),
    sorting,
    setSorting,
    setFocusIdx,
    scrollRef,
  });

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
    fetchingFirstPage: cq.fetchingFirstPage,
    sort: serverSorted ? routeSort : undefined,
    quietSort: !chosenSort,
    sortState,
    sortLabel: sortedSpec?.header,
    refusal: serverSorted ? sortNotice : null,
    listingIdentity,
    staleDetail,
  });

  const resultCount = exactResultCount ?? (compactMode ? displayCount : (cq.result.count ?? displayCount));
  // WHY: until the last page is read this is the number of evidence rows loaded; "250건" would read as the whole result.
  const countIsLoadedRows = !compactMode && cq.result.count === null && (cq.truncated || cq.canLoadMore);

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
  const columnNotes = hiddenColumnNotes(autoHidden, specById, visibility, uniformValues);
  const widthHidden = [...autoHidden].flatMap(([id, reason]) =>
    reason === "width" && visibility[id] !== false ? [id] : [],
  );
  const columnHint = hintsActive
    ? [...columnNotes.map((note) => specById.get(note.id)), ...specs].find((spec) => spec?.emptyHint)
        ?.emptyHint
    : undefined;
  const docs = docsScope(ref.category);
  const foldedDocs = Number(cq.pageMeta?.docs_folded ?? 0);
  const statusLines = gridStatusLines(cq, ntfsJoin, exactResultCount);
  const emptyState = gridEmptyState({
    runId,
    ref,
    hasKeywords: Boolean(route.search && route.search.keywords.length > 0),
    sortBuilding,
    filteredListing: Boolean(
      filtersActive ||
        needle ||
        (ref.id === "search" && route.search) ||
        (ref.id === "review" && ref.status) ||
        (ref.id === "docs" && docs.view === "matched"),
    ),
    clientTextFilter,
    compactMode,
    emptyText: def.emptyText,
    folderOnly: ref.id === "files" && shell.route.dir !== undefined && !shell.route.rec,
    partial: cq.truncated && cq.loadedCount === 0,
  });

  const serverFiltering =
    cq.serverColumnFilters || filterTypes.length > 0 || Boolean(storePath) || serverTextFilter;

  // Stage toolbar (visual-polish S2): 검토 = review status + tag, 보고 = output kind; 탐색 = filter popover.
  const toolbarVariant: FilterBarVariant =
    ref.id === "review" ? "review" : ref.id === "outputs" ? "report" : "explore";
  // 종류 choices come from the UNFILTERED rows (useCollectionQuery → filter store typeOptions):
  // picking one kind must not make the others disappear from the menu (review B2-4).
  const typeOptions = useFilterStore((s) => s.typeOptions);
  const kindOptions =
    ref.id === "outputs" ? [...typeOptions].sort((a, b) => a.localeCompare(b, "ko")) : undefined;

  const { flagNotices, channelGroupLabels } = useRunTreeNotices(ref, runTree.data);

  // 열 설정 overflow at the end of the 조건 줄 (U-F1): 열 선택 (+ catalogue auxiliary columns,
  // record fields) and the column-filter row; 열 구성 / 밀도 live in the 조건 panel.
  const auxIds = family ? auxColumnIds(family).filter((id) => columns.some((c) => c.id === id)) : [];
  const toggleReport = () => shell.patchRoute({ report: reporting ? undefined : true }, { replace: true });
  const columnMenu = (
    <ColumnMenu
      preset={preset}
      columns={columns}
      visibility={visibility}
      onToggleColumn={toggleColumn}
      columnNote={
        <ColumnNote
          notes={columnNotes}
          scope={columnNoteScope(cq.loadedRows.length, cq.total)}
          hint={columnHint}
          onShow={(id) => {
            toggleColumn(id, true);
            announce(`${specById.get(id)?.header ?? id} 열을 다시 표시했습니다.`);
          }}
        />
      }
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
      onReport={reportable ? toggleReport : undefined}
    />
  );
  const choosePreset = (next: GridPreset) => {
    setPreset(next);
    writeStored(PRESET_KEY, next);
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
      {reporting && (
        <ReportStrip
          columns={reportColumns}
          focused={focusedRow}
          selectedRow={draft?.rows.length === 1 ? draft.rows[0] : undefined}
          selection={selectedKeys.size}
          reason={draftReason}
          filters={columnFilters?.length ?? 0}
          toggle={toggleReport}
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
        resultCount={
          runId
            ? {
                // WHY: a list that failed to load has no count; "0건" would read as no such evidence.
                count: cq.isLoading || (cq.error && displayCount === 0) ? null : resultCount,
                loading: cq.isLoading,
                loadingMore: cq.isFetching && !cq.fetchingFirstPage,
                atLeast: countIsLoadedRows,
              }
            : undefined
        }
        trailing={reporting ? undefined : columnMenu}
        channelGroupLabels={channelGroupLabels}
        extra={
          ref.id === "docs" ? (
            <DocsMatchedToggle
              on={docs.view === "matched"}
              onChange={(on) => route.navigate({ id: "docs", category: docsCategory(on, docs.software) }, q)}
            />
          ) : undefined
        }
      />

      {ref.id === "review" && (
        <div className="grid-colnote">
          원본 추출은 파일 전체를 복사합니다. 태그하지 않은 기록도 포함될 수 있습니다. 선택 행만 필요하면
          CSV를 사용하세요.
        </div>
      )}
      <GridNotices
        sortStatus={
          serverSorted
            ? { text: sortStatusText, progress: sortBuilding ? sortState.progress : undefined }
            : undefined
        }
        statusLines={statusLines}
        fold={
          ref.id === "docs" && (docs.software ? docs.view !== "unmatched" : foldedDocs > 0)
            ? {
                count: docs.software ? null : foldedDocs,
                onToggle: () =>
                  route.navigate(
                    { id: "docs", category: docsCategory(docs.view === "matched", !docs.software) },
                    q,
                  ),
              }
            : undefined
        }
        flagNotices={flagNotices}
        narrowedColumns={widthHidden.map((id) => specById.get(id)?.header ?? id)}
        onShowColumns={() => {
          for (const id of [...specs.map((spec) => spec.id), ...widthHidden]) toggleColumn(id, true);
        }}
        reviewMapError={cq.reviewMapError}
        onRetryReviewMap={cq.refetchReviewMap}
      />

      {cq.error && displayCount > 0 ? (
        <ErrorState banner message={`목록을 불러오지 못했습니다. ${cq.error.message}`} onRetry={cq.refetch} />
      ) : null}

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
              <GridHeader
                visibleColumns={visibleColumns}
                specs={specs}
                widths={widths}
                lefts={lefts}
                headerNotes={headerNotes}
                sortOf={sortOf}
                sortReason={sortReason}
                cycleSort={cycleSort}
                timeHeaderZone={timeHeaderZone}
                hintsActive={hintsActive}
                hintPrefix={hintPrefix}
                setColumnSizing={setColumnSizing}
              />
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
                    resting={resting}
                    specs={specs}
                    widths={widths}
                    lefts={lefts}
                    onMenuButton={onMenuButton}
                    menuOpen={menuAnchor !== null && menuRow === item.index}
                    menuId={menuId}
                    onToggle={toggleAt}
                    ariaRowOffset={headRows + 1}
                    headerZone={timeHeaderZone}
                  />
                );
              })}
            </div>
            {displayCount === 0 && cq.isLoading && runId ? (
              <GridSkeletonRows specs={specs} widths={widths} rowHeight={rowHeight} />
            ) : null}
          </div>
          {cq.error && displayCount === 0 ? (
            <div className="grid-failed">
              <ErrorState message={`목록을 불러오지 못했습니다. ${cq.error.message}`} onRetry={cq.refetch} />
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
          onTagPromptChange={changeTagPrompt}
          onNote={runId ? (note) => void runNote(host, note) : undefined}
          onHeight={setBatchHeight}
        />
      </div>

      <GridFooter
        total={exactResultCount}
        shown={displayCount}
        truncated={cq.truncated}
        unreadableRows={cq.unreadableRows}
        timeUndecidedRows={cq.timeUndecidedRows}
        filtering={needle !== ""}
        serverTextFilter={serverTextFilter}
        sorting={clientSorting}
        loadedCount={cq.loadedCount}
        canLoadMore={compactMode && cq.canLoadMore}
        scanned={cq.scanned}
        onLoadMore={cq.loadMore}
        loading={cq.isFetching}
        failed={Boolean(cq.error) && displayCount === 0}
        scope={cq.category ? categoryScopeText(cq.category) : undefined}
      />
      {extractResult ? (
        <section className="grid-extract" aria-label="추출 결과">
          <strong>{extractSentence(extractResult)}</strong>
          {extractResult.skipped.slice(0, 3).map((item) => (
            <span key={item.original_path} className="grid-note">
              {item.original_path}: {item.reason}
            </span>
          ))}
          <button
            type="button"
            className="button"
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
          <button type="button" className="button ghost push-end" onClick={() => setExtractResult(null)}>
            닫기
          </button>
        </section>
      ) : null}
      <RowMenu
        id={menuId}
        anchor={menuAnchor}
        context={context}
        onClose={() => {
          closeMenu();
          returnToGrid();
        }}
        onDisabled={(reason) => toast.show(reason, "info")}
      />
    </section>
  );
}
