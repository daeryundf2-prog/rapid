// biome-ignore-all lint/a11y/useSemanticElements: virtualized ARIA grid of tiles; cells are positioned divs, not a <table>
/**
 * 썸네일 보기 (S9, plan X16): a virtualized ARIA grid of image tiles for the
 * files collection and the media artifact kinds. The gallery endpoint is
 * anchored on one file's folder, so the tiles come from the collection rows
 * filtered to image extensions; each visible tile loads a server-cached JPEG
 * thumbnail (`source-thumbnail`) through the authenticated blob fetch, at most
 * THUMB_CONCURRENCY at a time, and falls back to the original (source-file)
 * only when the thumbnail call fails. Only mounted tiles load.
 *
 * Keys (roving tabindex): arrows, Home/End (row), Ctrl+Home/End (all),
 * PageUp/PageDown; Enter = open in the viewer (image mode); Space = select;
 * R/X/I/B/1–5 act on the focused tile through the shared review commands
 * (the viewer target follows tile focus, as it follows grid focus).
 *
 * 미디어 탐색기 (plan r4 §2.2): 관련 미디어 / 유사 사진 찾기 / 카메라·촬영일 그룹 panel
 * (MediaExplorerPanel); a result set can narrow the grid ("격자에 이 묶음만") or select its tiles.
 */

import { useVirtualizer } from "@tanstack/react-virtual";
import {
  type CSSProperties,
  type KeyboardEvent,
  type MouseEvent,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { announce, DisabledReason } from "../../a11y";
import type { CollectionRef, GridRow } from "../../contracts/collection";
import { sameEvidenceRow } from "../../contracts/rowRef";
import { rowKeyOf } from "../../state/slices/selection";
import { useAppStore } from "../../state/store";
import {
  MEDIA_PANEL_LABELS,
  MediaExplorerPanel,
  type MediaPanelMode,
  type MediaSet,
  mediaPathKey,
  NO_ACTIVE_IMAGE_REASON,
} from "../explorers/MediaExplorerPanel";
import { useGridLocalStore, useRoute, useSelection, useViewerTarget } from "../grid/adapter";
import { baseName } from "../grid/columns/common";
import { useLostCursor } from "../grid/cursorRow";
import { buildViewerTarget } from "../grid/gridCommands";
import { PAGE_SIZE, useCollectionQuery } from "../grid/useCollectionQuery";
import { cursorChosen, noteListState, publishUnchosen } from "../review/judgeCursor";
import { MediaBlurToggle, RelatedMediaBadge } from "../review/MediaTools";
import { useRowInViewer } from "../review/useChosenRow";
import { THUMB_SIZES, type ThumbSizeName, useViewPrefs } from "../review/viewPrefs";
import { errorText } from "../viewer/useAsync";
import { CutCaches } from "./CutCaches";
import { CACHED_PICTURE_KIND, cachedPicture } from "./cachedPicture";
import {
  isFolded,
  isUnreadablePicture,
  mergeImageRows,
  narrowedActiveIndex,
  narrowRows,
  tileIndexForPath,
} from "./mediaRows";
import { SelectionBar } from "./SelectionBar";
import { Tile } from "./ThumbTile";
import { useThumbsOff } from "./thumbnailBlobs";
import {
  gridMove,
  isDocumentRow,
  isTileRow,
  sortThumbs,
  THUMB_SORT_LABELS,
  type ThumbSort,
} from "./thumbnails";
import { useThumbRowSource } from "./useThumbRowSource";
import { useThumbScan } from "./useThumbScan";
import { useElementWidth, useViewRows } from "./useViewRows";
import { EmptyState, ErrorState, LoadingCard } from "./ViewState";

/** Tile height for a tile edge: the frame is square, the caption line adds 20 px. */
function tileHeightFor(tile: number): number {
  return tile + 20;
}

const DOCUMENT_REASON = "문서에는 쓸 수 없습니다. 사진을 고르면 쓸 수 있습니다";

const TILE_KINDS = ["모두", "사진과 동영상", "문서"] as const;
type TileKind = (typeof TILE_KINDS)[number];

const MEDIA_IMAGE_REF: CollectionRef = { id: "artifacts", kind: "media-image" };

export function ThumbnailView() {
  const route = useRoute();
  // Films sit in the same grid as photographs: the server renders a poster frame for both.
  const { cq, rows: routeRows, runId } = useViewRows({ predicate: isTileRow, textFilter: true });
  // The files listing can hold its images far past the first pages: also read the media-image artifacts.
  // A folder of the file system explorer (or a special node) lists only its own files.
  const withArtifacts =
    route.collection.id === "files" && route.collection.dir === undefined && !route.collection.special;
  const media = useCollectionQuery(
    { ref: MEDIA_IMAGE_REF, offset: 0, limit: PAGE_SIZE },
    { runId: withArtifacts ? route.runId : null, passive: true },
  );
  const mediaRows = useMemo(() => media.loadedRows.filter(isTileRow), [media.loadedRows]);
  const rows = useMemo(
    () => (withArtifacts ? mergeImageRows(routeRows, mediaRows) : routeRows),
    [withArtifacts, routeRows, mediaRows],
  );
  const { selectedKeys, select } = useSelection();
  const { publishFocusedRow, requestFocus } = useViewerTarget();
  const [sort, setSort] = useState<ThumbSort>("name-asc");
  const [wanted, setWanted] = useState<TileKind>("모두");
  // WHY: evidence: only the list of files offers the choice; elsewhere one made there would hide the rows without a word.
  const kinds = route.collection.id === "files" ? wanted : "모두";
  const allSorted = useMemo(
    () =>
      sortThumbs(
        kinds === "모두" ? rows : rows.filter((row) => isDocumentRow(row) === (kinds === "문서")),
        sort,
      ),
    [rows, sort, kinds],
  );
  // 미디어 탐색기: panel mode and the result set the grid is narrowed to (null = every image).
  const [panel, setPanel] = useState<MediaPanelMode | null>(null);
  const [narrow, setNarrow] = useState<MediaSet | null>(null);
  const panelId = useId();
  const nodeKey = `${route.runId}|${route.collection.id}|${route.collection.kind ?? ""}|${route.collection.dir ?? ""}|${route.collection.special ?? ""}`;
  // biome-ignore lint/correctness/useExhaustiveDependencies: nodeKey is the trigger
  useEffect(() => setNarrow(null), [nodeKey]);
  const [showUnreadable, setShowUnreadable] = useState(false);
  const unreadable = useMemo(() => allSorted.filter(isFolded).length, [allSorted]);
  const shown = useMemo(
    () => (showUnreadable ? allSorted : allSorted.filter((row) => !isFolded(row))),
    [allSorted, showUnreadable],
  );
  const sorted = useMemo(() => narrowRows(shown, narrow), [shown, narrow]);
  const loadedKeys = useMemo(() => new Set(rows.map((row) => mediaPathKey(row.sourcePath ?? ""))), [rows]);
  const documents = useMemo(() => sorted.filter(isDocumentRow).length, [sorted]);
  const pictures = useMemo(
    () => sorted.filter((row) => !isUnreadablePicture(row)).length - documents,
    [sorted, documents],
  );
  const counted = [
    pictures || !documents ? `이미지 ${pictures.toLocaleString("ko-KR")}건` : "",
    documents ? `문서 ${documents.toLocaleString("ko-KR")}건` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  // WHY: provenance: the media tools go by the path of a picture file, and every picture of a cache has the cache's.
  const inCache = route.collection.kind === CACHED_PICTURE_KIND;
  const docsOnly = route.collection.id === "docs";
  const [scroller, setScroller] = useState<HTMLDivElement | null>(null);
  const width = useElementWidth(scroller, 800);
  // 사진 크기: the examiner going through ten thousand pictures sets how big one is.
  const thumbSizeName = useViewPrefs((s) => s.thumbSize);
  const setThumbSize = useViewPrefs((s) => s.setThumbSize);
  const tile = THUMB_SIZES[thumbSizeName];
  const tileHeight = tileHeightFor(tile.tile);
  const columns = Math.max(1, Math.floor(width / tile.tile));
  const rowCount = Math.ceil(sorted.length / columns);
  const virtualizer = useVirtualizer({
    count: rowCount,
    getScrollElement: () => scroller,
    estimateSize: () => tileHeight,
    overscan: 2,
    initialRect: { width: 800, height: 600 },
  });
  const virtualRows = virtualizer.getVirtualItems();
  const lastVisibleRow = virtualRows.at(-1)?.index ?? 0;
  const [active, setActive] = useState(0);
  const activeIndex = Math.min(active, Math.max(sorted.length - 1, 0));
  const pendingFocus = useRef<number | null>(null);

  const wantMore = sorted.length < (lastVisibleRow + 3) * columns;
  const { capped, scanned, fetching, paging, loadMoreAll } = useThumbScan(cq, media, withArtifacts, wantMore);

  // Move DOM focus onto the target tile once it is rendered (tiles are virtualized).
  useEffect(() => {
    if (pendingFocus.current === null) return;
    const el = scroller?.querySelector<HTMLElement>(`[data-thumb-index="${pendingFocus.current}"]`);
    if (el) {
      pendingFocus.current = null;
      el.focus();
    }
  });

  const publish = (row: GridRow | undefined) => {
    if (!row || !runId) return;
    // WHY: Alt+← can put another evidence row in the viewer than the one last chosen here; the next verdict goes to the viewer's.
    const target = useAppStore.getState().viewerTarget;
    const mode = cachedPicture(row) || isDocumentRow(row) ? undefined : "image";
    const same =
      target?.runId === runId &&
      target.preferredMode === mode &&
      // WHY: provenance: a row restored from an address has no file yet, and choosing its picture gives it one.
      target.sourcePath === row.sourcePath &&
      sameEvidenceRow(target.ref, row.ref);
    if (same) return;
    publishFocusedRow(row, buildViewerTarget(runId, row, mode));
  };

  // WHY: a new order or filter puts another picture at this position: the active tile is the evidence row in the viewer.
  const inViewer = useAppStore((state) => state.viewerTarget);
  const shownKey = inViewer && inViewer.runId === runId ? rowKeyOf(inViewer.ref) : null;
  const place = shownKey ? sorted.findIndex((row) => row.rowKey === shownKey) : activeIndex;
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the picture in the viewer changes
  useEffect(() => {
    if (place < 0) return;
    setActive(place);
    // WHY: Alt+← changes the evidence row while the keyboard is still on the picture chosen last; Space and the arrows would act there.
    const held = document.activeElement?.closest<HTMLElement>("[data-thumb-index]");
    if (!held || !scroller?.contains(held) || held.dataset.thumbIndex === String(place)) return;
    pendingFocus.current = place;
    virtualizer.scrollToIndex(Math.floor(place / columns), { align: "auto" });
  }, [place]);
  // WHY: the first picture has a frame before anyone chose it; only the evidence row that the viewer shows is judged.
  useLostCursor(place < 0 || !shownKey, shownKey ?? "");
  useRowInViewer(place >= 0 ? sorted[place] : undefined);
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, when the gallery takes the list's place
  useEffect(() => useGridLocalStore.getState().mirrorSelection(), []);

  const focusTile = (index: number) => {
    cursorChosen();
    setActive(index);
    pendingFocus.current = index;
    virtualizer.scrollToIndex(Math.floor(index / columns), { align: "auto" });
  };

  const toggle = (row: GridRow) => {
    const next = new Set(selectedKeys);
    if (next.has(row.rowKey)) next.delete(row.rowKey);
    else next.add(row.rowKey);
    select([...next]);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    // WHY: Alt+arrow is the viewer's history; taken as a plain arrow it would put another evidence row in the viewer.
    if (event.altKey) return;
    const index = place >= 0 ? activeIndex : Number(event.currentTarget.dataset.thumbIndex ?? activeIndex);
    const row = sorted[index];
    const pageRows = Math.max(1, virtualRows.length - 2);
    const next = gridMove(index, event, columns, sorted.length, pageRows);
    if (next !== null) {
      event.preventDefault();
      if (next !== index) focusTile(next);
      return;
    }
    if (!row) return;
    if (event.key === "Enter") {
      event.preventDefault();
      onOpen(index);
    } else if (event.key === " ") {
      event.preventDefault();
      toggle(row);
    } else if (event.key === "Escape" && selectedKeys.size > 0) {
      event.preventDefault();
      select([]);
    }
  };

  const onClick = (event: MouseEvent<HTMLDivElement>, index: number) => {
    const row = sorted[index];
    if (!row) return;
    if (event.ctrlKey || event.metaKey) {
      toggle(row);
      return;
    }
    setActive(index);
    cursorChosen();
    publish(row);
  };

  const onOpen = (index: number) => {
    publish(sorted[index]);
    requestFocus();
  };

  const onFocus = (index: number) => {
    setActive(index);
    publishUnchosen(() => publish(sorted[index]));
  };

  const selectedRows = useMemo(
    () => sorted.filter((r) => selectedKeys.has(r.rowKey)),
    [sorted, selectedKeys],
  );
  useEffect(
    () =>
      noteListState(
        `${place}|${sorted[activeIndex]?.rowKey ?? ""}|${selectedRows.length}|${selectedKeys.size}`,
      ),
    [place, sorted, activeIndex, selectedRows, selectedKeys],
  );
  // Shell review tools (같은 해시 행에 태그 전파, digit tag keys) act on this selection too, and
  // J / K from the viewer walk the gallery: with a picture open big, the next key is the next
  // picture. Without moveFocus those keys were disabled here ("행 목록이 열려 있지 않습니다").
  useThumbRowSource({
    selectedRows,
    cq,
    sorted,
    activeIndex,
    // Unscanned rows remain: a stop at the loaded end must not announce "none left".
    canLoadMore: cq.canLoadMore || (withArtifacts && media.canLoadMore),
    select,
    moveTo: (index: number, domFocus: boolean) => {
      setActive(index);
      cursorChosen();
      if (domFocus) pendingFocus.current = index;
      virtualizer.scrollToIndex(Math.floor(index / columns), { align: "auto" });
      publish(sorted[index]);
    },
  });
  // Examiner protection (AXIOM E3): blurred thumbnails, Shift+B / toolbar toggle, kept across reloads.
  const mediaBlur = useViewPrefs((s) => s.mediaBlur);
  const thumbsOff = useThumbsOff((s) => s.reason);

  if (cq.error && cq.loadedCount === 0) {
    return (
      <ErrorState message={`썸네일을 불러오지 못했습니다. ${errorText(cq.error)}`} onRetry={cq.refetch} />
    );
  }
  if (cq.isLoading) return <LoadingCard label="썸네일을 불러오는 중…" />;
  if (rows.length === 0) {
    if (paging) {
      return <LoadingCard label={`이미지를 찾는 중… (${scanned.toLocaleString("ko-KR")}행 검사)`} />;
    }
    return (
      <EmptyState
        title="이 노드에는 썸네일로 표시할 이미지나 문서가 없습니다."
        hint="열 보기에서 전체 행을 확인하거나 필터를 조정하세요."
      >
        {capped ? (
          <button type="button" className="view-link" onClick={loadMoreAll}>
            더 불러오기
          </button>
        ) : null}
      </EmptyState>
    );
  }

  const activeRow = sorted[activeIndex];
  const activeRef = activeRow?.ref;
  const activeRefId =
    activeRef?.collection === "artifacts"
      ? activeRef.locator.replace("/artifacts/", `/${activeRef.kind}/`)
      : (activeRef?.locator ?? null);
  const activeName = activeRow ? baseName(activeRow.sourcePath) || activeRow.title : "";
  const activePicture = activeRow && !isDocumentRow(activeRow) ? activeRow : null;
  const togglePanel = (mode: MediaPanelMode) => {
    const next = panel === mode ? null : mode;
    setPanel(next);
    // WHY: evidence: the button of a closed panel is off on a document, and would drop the focus with it.
    if (!next && activeRow && !activePicture) focusTile(activeIndex);
    announce(
      next ? `${MEDIA_PANEL_LABELS[mode]} 패널을 엽니다` : `${MEDIA_PANEL_LABELS[mode]} 패널을 닫았습니다`,
    );
  };
  const narrowTo = (set: MediaSet | null) => {
    setNarrow(set);
    if (set) setWanted("모두");
    // Keep the tile the examiner was on when it is part of the new set.
    setActive(narrowedActiveIndex(allSorted, set, activeRow?.sourcePath));
    announce(
      set ? `격자를 ${set.label} ${set.paths.length}건으로 좁혔습니다` : "격자에 모든 이미지를 표시합니다",
    );
  };
  const selectSet = (set: MediaSet) => {
    const wanted = new Set(set.paths.map(mediaPathKey));
    const keys = allSorted
      .filter((row) => wanted.has(mediaPathKey(row.sourcePath ?? "")))
      .map((row) => row.rowKey);
    select(keys);
    announce(`${set.label}: 이미지 ${keys.length}개를 선택했습니다. 선택 막대에서 태그를 붙일 수 있습니다`);
  };
  const focusPath = (path: string): boolean => {
    const index = tileIndexForPath(sorted, path);
    if (index < 0) return false;
    focusTile(index);
    return true;
  };
  const openRecord = (recordIndex: number) => {
    if (!runId) return;
    useAppStore.getState().navigate({
      runId,
      collection: "artifacts",
      kind: "media-image",
      view: "thumbnails",
      row: { collection: "artifacts", kind: "media-image", locator: `/artifacts/${recordIndex}` },
    });
  };
  const panelButton = (mode: MediaPanelMode, needsImage: boolean) => (
    <DisabledReason
      key={mode}
      reason={
        !needsImage || panel === mode || activePicture
          ? undefined
          : activeRow
            ? DOCUMENT_REASON
            : NO_ACTIVE_IMAGE_REASON
      }
    >
      <button
        type="button"
        className="button ghost"
        aria-pressed={panel === mode}
        aria-controls={panel === mode ? panelId : undefined}
        data-testid={`media-panel-${mode}`}
        onClick={() => togglePanel(mode)}
      >
        {MEDIA_PANEL_LABELS[mode]}
      </button>
    </DisabledReason>
  );
  return (
    <div
      className="view-pane thumb-view"
      data-media-blur={mediaBlur ? "" : undefined}
      style={{ "--thumb-tile": `${tile.tile}px`, "--thumb-frame": `${tile.frame}px` } as CSSProperties}
    >
      <div className="view-toolbar">
        <span className="view-count" title={`${scanned.toLocaleString("ko-KR")}행 검사`}>
          {counted}
          {fetching ? " · 불러오는 중…" : ""}
        </span>
        {unreadable ? (
          <button
            type="button"
            className="button ghost"
            data-testid="thumb-unreadable-toggle"
            aria-pressed={showUnreadable}
            onClick={() => setShowUnreadable(!showUnreadable)}
          >
            {inCache ? "아이콘·그림이 없거나 읽지 못한 항목" : "아이콘·읽을 수 없는 이미지"}{" "}
            {unreadable.toLocaleString("ko-KR")}개 {showUnreadable ? "숨기기" : "보기"}
          </button>
        ) : null}
        <label className="view-field">
          정렬 기준
          <select value={sort} onChange={(event) => setSort(event.target.value as ThumbSort)}>
            {(Object.keys(THUMB_SORT_LABELS) as ThumbSort[]).map((key) => (
              <option key={key} value={key}>
                {THUMB_SORT_LABELS[key]}
              </option>
            ))}
          </select>
        </label>
        {route.collection.id === "files" ? (
          <label className="view-field">
            볼 것
            <select value={wanted} onChange={(event) => setWanted(event.target.value as TileKind)}>
              {TILE_KINDS.map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <label className="view-field">
          {docsOnly ? "크기" : "사진 크기"}
          <select
            data-testid="thumb-size"
            value={thumbSizeName}
            onChange={(event) => setThumbSize(event.target.value as ThumbSizeName)}
          >
            {(Object.keys(THUMB_SIZES) as ThumbSizeName[]).map((key) => (
              <option key={key} value={key}>
                {key}
              </option>
            ))}
          </select>
        </label>
        {capped ? (
          <button type="button" className="button ghost" onClick={loadMoreAll}>
            더 불러오기
          </button>
        ) : null}
        <MediaBlurToggle />
        {inCache || docsOnly ? null : (
          <>
            {panelButton("related", true)}
            {panelButton("similar", true)}
            {panelButton("groups", false)}
          </>
        )}
        {narrow ? (
          <span className="media-narrow" data-testid="media-narrow">
            격자: {narrow.label} ({sorted.length.toLocaleString("ko-KR")}건 표시)
            <button type="button" className="button ghost" onClick={() => narrowTo(null)}>
              모두 보기
            </button>
          </span>
        ) : null}
        <RelatedMediaBadge
          runId={runId ?? null}
          path={inCache || !activeRow || isDocumentRow(activeRow) ? null : (activeRow.sourcePath ?? null)}
          name={activeRow ? baseName(activeRow.sourcePath) || activeRow.title : ""}
        />
      </div>
      {thumbsOff ? (
        <p className="explorer-note" role="status" data-testid="thumbs-off">
          {thumbsOff} 지금은 원본 이미지를 그대로 불러와 표시합니다.
        </p>
      ) : null}
      {inCache ? (
        <p className="explorer-note">
          Windows가 만들어 둔 작은 그림입니다. 원본 파일이 지워져도 남을 수 있고, 어느 파일의 그림인지는
          캐시에 적혀 있지 않습니다.
          {runId ? <CutCaches runId={runId} /> : null}
        </p>
      ) : null}
      {panel && !inCache && runId ? (
        <div id={panelId}>
          <MediaExplorerPanel
            // Another run: its camera / date groups and the picked group start over.
            key={runId}
            runId={runId}
            mode={panel}
            activePath={activePicture?.sourcePath ?? null}
            activeRefId={activeRefId}
            activeName={activeName}
            noImageReason={activeRow && !activePicture ? DOCUMENT_REASON : NO_ACTIVE_IMAGE_REASON}
            loadedKeys={loadedKeys}
            onNarrow={narrowTo}
            onSelect={selectSet}
            onFocusPath={focusPath}
            onOpenRecord={openRecord}
          />
        </div>
      ) : null}
      <SelectionBar
        runId={runId}
        rows={selectedRows}
        hidden={selectedKeys.size - selectedRows.length}
        onClear={() => select([])}
      />
      {sorted.length === 0 ? (
        <p className="explorer-note" data-testid="media-narrow-empty">
          {narrow
            ? '이 묶음의 이미지가 아직 격자에 불러와지지 않았습니다. "모두 보기"로 돌아가거나 더 불러오세요.'
            : paging
              ? "그림을 찾는 중…"
              : capped
                ? "여기까지는 그림으로 보여 줄 항목이 없습니다. 더 불러오기를 누르면 이어서 찾습니다."
                : unreadable
                  ? "그림으로 보여 줄 항목이 없습니다. 아이콘과 읽지 못한 항목은 위의 단추로 봅니다."
                  : "그림으로 보여 줄 항목이 없습니다."}
        </p>
      ) : null}
      <div
        ref={setScroller}
        className="thumb-scroll"
        role="grid"
        aria-label={`썸네일 격자, 이미지 ${pictures}개${documents ? `, 문서 ${documents}개` : ""}`}
        aria-rowcount={rowCount}
        aria-colcount={columns}
        aria-multiselectable="true"
      >
        <div className="thumb-body" style={{ height: virtualizer.getTotalSize() }}>
          {virtualRows.map((item) => {
            const start = item.index * columns;
            const tiles = sorted.slice(start, start + columns);
            return (
              // biome-ignore lint/a11y/useFocusableInteractive: rows are not focus stops; the cells carry the roving tabindex (ARIA grid)
              <div
                key={item.key}
                role="row"
                aria-rowindex={item.index + 1}
                className="thumb-row"
                style={{ transform: `translateY(${item.start}px)`, height: tileHeight }}
              >
                {tiles.map((row, col) => {
                  const index = start + col;
                  return (
                    <Tile
                      key={row.rowKey}
                      row={row}
                      index={index}
                      column={col}
                      runId={runId ?? ""}
                      thumbSize={tile.request}
                      active={index === activeIndex}
                      selected={selectedKeys.has(row.rowKey)}
                      onKeyDown={onKeyDown}
                      onClick={onClick}
                      onOpen={onOpen}
                      onFocus={onFocus}
                    />
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
