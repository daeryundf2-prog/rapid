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
  memo,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { create } from "zustand";
import { announce, DisabledReason } from "../../a11y";
import { ApiError } from "../../api/client";
import { fetchSourceImage, fetchSourceThumbnailBlob, isArchiveEntryPath } from "../../api/viewer";
import { VerdictShape } from "../../components/VerdictGlyph";
import type { CollectionRef, GridRow } from "../../contracts/collection";
import { encodeRowRef } from "../../contracts/rowRef";
import { useAppStore } from "../../state/store";
import {
  MEDIA_PANEL_LABELS,
  MediaExplorerPanel,
  type MediaPanelMode,
  type MediaSet,
  mediaPathKey,
  NO_ACTIVE_IMAGE_REASON,
} from "../explorers/MediaExplorerPanel";
import { hasActiveFilters } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { useRoute, useSelection, useViewerTarget } from "../grid/adapter";
import { formatBytes, rowMark } from "../grid/columns/common";
import { buildViewerTarget, rowFocusTarget } from "../grid/gridCommands";
import { PAGE_SIZE, useCollectionQuery } from "../grid/useCollectionQuery";
import { MediaBlurToggle, RelatedMediaBadge } from "../review/MediaTools";
import { registerRowSource } from "../review/rowSource";
import { DEFAULT_THUMB_SIZE, THUMB_SIZES, type ThumbSizeName, useViewPrefs } from "../review/viewPrefs";
import { errorText, useBlobUrl } from "../viewer/useAsync";
import { SelectionBar } from "./SelectionBar";
import {
  createLimiter,
  gridMove,
  isTileRow,
  isVideoRow,
  rowSize,
  sortThumbs,
  THUMB_SORT_LABELS,
  type ThumbSort,
} from "./thumbnails";
import { useAutoLoad, useElementWidth, useViewRows } from "./useViewRows";
import { EmptyState, ErrorState, LoadingCard, PageErrorNote } from "./ViewState";

export const TILE_WIDTH = THUMB_SIZES[DEFAULT_THUMB_SIZE].tile;
export const TILE_HEIGHT = TILE_WIDTH + 20;
/** Tile height for a tile edge: the frame is square, the caption line adds 20 px. */
export function tileHeightFor(tile: number): number {
  return tile + 20;
}
/**
 * Rows scanned automatically while looking for images (then "더 불러오기"). An examiner going
 * through a phone's pictures has tens of thousands of them, so the scan runs far past the first
 * screens; "더 불러오기" then pulls a block at a time rather than one page per click.
 */
export const THUMB_AUTOLOAD_PAGES = 48;
export const THUMB_AUTOLOAD_ROWS = THUMB_AUTOLOAD_PAGES * PAGE_SIZE;
/** Pages one "더 불러오기" click pulls (a click per 250 rows was dozens of clicks for 10,000). */
export const THUMB_LOAD_MORE_PAGES = 8;
const MEDIA_IMAGE_REF: CollectionRef = { id: "artifacts", kind: "media-image" };

/** Parallel thumbnail requests (browser + server decode budget). */
export const THUMB_CONCURRENCY = 6;
/** Requested thumbnail edge in px at the default tile size. */
export const THUMB_SIZE = THUMB_SIZES[DEFAULT_THUMB_SIZE].request;
const thumbSlots = createLimiter(THUMB_CONCURRENCY);
/**
 * Parallel poster frames: each one decodes a full video frame on the server (8K: hundreds of
 * MB), so films take at most this many of the thumbnail slots (the server enforces the same).
 */
export const POSTER_CONCURRENCY = 2;
const posterSlots = createLimiter(POSTER_CONCURRENCY);

/**
 * The server's 503 message while it cannot make thumbnails (썸네일 꺼짐(Pillow 없음)); null once one loads.
 * Tiles then show the originals, so the grid says why instead of silently loading full-size files.
 */
export const useThumbsOff = create<{ reason: string | null }>(() => ({ reason: null }));

/** Thumbnail first; the original only if the thumbnail call fails (not when aborted), an SVG as a data: URL. */
export function loadThumbBlob(
  runId: string,
  path: string,
  signal: AbortSignal,
  size: number = THUMB_SIZE,
): Promise<Blob | string> {
  return thumbSlots(signal, async () => {
    try {
      const thumb = await fetchSourceThumbnailBlob(runId, path, size, signal);
      if (useThumbsOff.getState().reason !== null) useThumbsOff.setState({ reason: null });
      return thumb;
    } catch (error) {
      if (signal.aborted) throw error;
      if (error instanceof ApiError && error.status === 503) useThumbsOff.setState({ reason: error.message });
      return fetchSourceImage(runId, path, signal);
    }
  });
}

/** Why the server gave a film no poster frame, short enough for a tile. */
export function posterFailureText(error: unknown): string {
  if (!(error instanceof ApiError)) return errorText(error);
  if (error.status === 503 && /opencv/i.test(error.message)) return "서버에 OpenCV 없음";
  if (error.status === 413) return "영상이 너무 큼";
  if (error.status === 415) return "첫 장면을 읽을 수 없음";
  if (error.status === 504) return "첫 장면 읽기 시간 초과";
  return error.message;
}

/**
 * A film's poster frame, and never the original: a video is gigabytes, so the image fallback of
 * loadThumbBlob would pull every whole clip into the tab (no OpenCV on the server = every clip).
 * A failure stays a placeholder that says why. A film waits for a poster slot before it takes a
 * thumbnail slot, so pictures keep loading while films queue.
 */
export function loadPosterBlob(
  runId: string,
  path: string,
  signal: AbortSignal,
  size: number = THUMB_SIZE,
): Promise<Blob> {
  return posterSlots(signal, () =>
    thumbSlots(signal, async () => {
      try {
        return await fetchSourceThumbnailBlob(runId, path, size, signal);
      } catch (error) {
        if (signal.aborted) throw error;
        throw new Error(posterFailureText(error));
      }
    }),
  );
}

function Thumb({ runId, path, size, video }: { runId: string; path: string; size: number; video: boolean }) {
  const archive = isArchiveEntryPath(path);
  // The size is part of the key: a bigger tile asks the server for a bigger rendition.
  const image = useBlobUrl(archive ? null : `thumb|${runId}|${size}|${path}`, (signal) =>
    video ? loadPosterBlob(runId, path, signal, size) : loadThumbBlob(runId, path, signal, size),
  );
  // WHY: on real evidence a text log can be named .jpg; its original fails to decode and left an empty tile.
  const [undecodable, setUndecodable] = useState<string | null>(null);
  if (image.url && image.url !== undecodable) {
    const url = image.url;
    return (
      <img className="thumb-img" src={url} alt="" draggable={false} onError={() => setUndecodable(url)} />
    );
  }
  if (video && image.status === "error") {
    return (
      <span className="thumb-placeholder" title={image.error ?? undefined}>
        영상 미리 보기 없음
        <span className="thumb-reason">{image.error}</span>
      </span>
    );
  }
  const failed = archive || image.status === "error" || image.url !== null;
  return <span className="thumb-placeholder">{failed ? "미리 보기 없음" : "불러오는 중…"}</span>;
}

const Tile = memo(function Tile({
  row,
  index,
  column,
  runId,
  thumbSize,
  active,
  selected,
  onKeyDown,
  onClick,
  onOpen,
  onFocus,
}: {
  row: GridRow;
  index: number;
  column: number;
  runId: string;
  thumbSize: number;
  active: boolean;
  selected: boolean;
  onKeyDown: (event: KeyboardEvent<HTMLDivElement>) => void;
  onClick: (event: MouseEvent<HTMLDivElement>, index: number) => void;
  onOpen: (index: number) => void;
  onFocus: (index: number) => void;
}) {
  const name = (row.sourcePath ?? row.title).split(/[\\/]/).pop() || row.title;
  const size = formatBytes(rowSize(row));
  // The grid's verdict (review status, else a 북마크 tag).
  const mark = rowMark(row);
  const video = isVideoRow(row);
  const label = [
    name,
    video ? "영상" : "",
    size,
    row.timestamp ?? "",
    mark?.label ?? "",
    selected ? "선택됨" : "",
  ]
    .filter(Boolean)
    .join(", ");
  return (
    <div
      role="gridcell"
      className="thumb-tile"
      aria-colindex={column + 1}
      aria-selected={selected}
      aria-label={label}
      tabIndex={active ? 0 : -1}
      data-thumb-index={index}
      data-active={active || undefined}
      data-review={row.reviewStatus ?? undefined}
      onKeyDown={onKeyDown}
      onClick={(event) => onClick(event, index)}
      onDoubleClick={() => onOpen(index)}
      onFocus={() => onFocus(index)}
    >
      <span className="thumb-frame">
        <Thumb runId={runId} path={row.sourcePath ?? ""} size={thumbSize} video={video} />
        {/* The poster frame looks like a photograph: the badge says it is a film. */}
        {video ? (
          <span className="thumb-video-badge" aria-hidden="true">
            ▶
          </span>
        ) : null}
      </span>
      <span className="thumb-caption">
        {/* The tile's aria-label names the verdict; the shape is its visual twin (F2). */}
        {mark ? <VerdictShape status={mark.id} /> : null}
        <span className="thumb-name" title={row.sourcePath ?? name}>
          {name}
        </span>
      </span>
    </div>
  );
});

/** Image rows de-duplicated by source path (the files listing and media-image artifacts overlap). */
export function mergeImageRows(primary: readonly GridRow[], extra: readonly GridRow[]): GridRow[] {
  const seen = new Set<string>();
  const out: GridRow[] = [];
  for (const row of [...primary, ...extra]) {
    const key = row.sourcePath ?? row.rowKey;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(row);
  }
  return out;
}

/** The rows a media set narrows the grid to (null = every row). */
export function narrowRows(rows: readonly GridRow[], set: MediaSet | null): GridRow[] {
  if (!set) return rows as GridRow[];
  const wanted = new Set(set.paths.map(mediaPathKey));
  return rows.filter((row) => wanted.has(mediaPathKey(row.sourcePath ?? "")));
}

function tileIndexForPath(rows: readonly GridRow[], path: string): number {
  const exact = rows.findIndex((row) => row.sourcePath === path);
  if (exact !== -1) return exact;
  const key = mediaPathKey(path);
  return rows.findIndex((row) => mediaPathKey(row.sourcePath ?? "") === key);
}

/** Where the active tile lands after narrowing / widening: the same image if still shown, else 0. */
export function narrowedActiveIndex(
  rows: readonly GridRow[],
  set: MediaSet | null,
  activePath: string | null | undefined,
): number {
  if (!activePath) return 0;
  const index = tileIndexForPath(narrowRows(rows, set), activePath);
  return index >= 0 ? index : 0;
}

const UNREADABLE_TYPE = "media-image-unreadable";
const ICON_MAX_SIDE = 100;

function isFolded(row: GridRow): boolean {
  if (row.artifactType === UNREADABLE_TYPE) return true;
  const details = row.fields.details as Record<string, unknown> | undefined;
  const width = details?.width;
  const height = details?.height;
  return typeof width === "number" && typeof height === "number" && Math.max(width, height) < ICON_MAX_SIDE;
}

export function ThumbnailView() {
  const route = useRoute();
  // Films sit in the same grid as photographs: the server renders a poster frame for both.
  const { cq, rows: routeRows, runId, q } = useViewRows({ predicate: isTileRow, textFilter: true });
  // The files listing can hold its images far past the first pages: also read the media-image artifacts.
  // WHY: a file system folder lists artifacts that pass none of the listing's conditions, so a filtered listing shows its own rows only.
  const filtered = useFilterStore((s) => hasActiveFilters(s.filters)) || Boolean(q);
  const { category } = route.collection;
  const withArtifacts =
    route.collection.id === "files" &&
    route.collection.dir === undefined &&
    !route.collection.special &&
    (category === undefined || category === "images") &&
    !filtered;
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
  const { target, publishFocusedRow, requestFocus } = useViewerTarget();
  const [sort, setSort] = useState<ThumbSort>("name-asc");
  const allSorted = useMemo(() => sortThumbs(rows, sort), [rows, sort]);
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
  const loadedKeys = useMemo(() => new Set(shown.map((row) => mediaPathKey(row.sourcePath ?? ""))), [shown]);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const width = useElementWidth(scrollRef, 800);
  // 사진 크기: the examiner going through ten thousand pictures sets how big one is.
  const thumbSizeName = useViewPrefs((s) => s.thumbSize);
  const setThumbSize = useViewPrefs((s) => s.setThumbSize);
  const tile = THUMB_SIZES[thumbSizeName];
  const tileHeight = tileHeightFor(tile.tile);
  const columns = Math.max(1, Math.floor(width / tile.tile));
  const rowCount = Math.ceil(sorted.length / columns);
  const virtualizer = useVirtualizer({
    count: rowCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => tileHeight,
    overscan: 2,
    initialRect: { width: 800, height: 600 },
  });
  const virtualRows = virtualizer.getVirtualItems();
  const lastVisibleRow = virtualRows.at(-1)?.index ?? 0;
  const [active, setActive] = useState(0);
  const activeIndex = Math.min(active, Math.max(sorted.length - 1, 0));
  const pendingFocus = useRef<number | null>(null);

  // "더 불러오기" raises the automatic scan's ceiling by a block, so one click pulls
  // THUMB_LOAD_MORE_PAGES pages instead of one: ten thousand pictures used to be dozens of clicks.
  const [extraRows, setExtraRows] = useState(0);
  const scanCeiling = THUMB_AUTOLOAD_ROWS + extraRows;
  const wantMore = sorted.length < (lastVisibleRow + 3) * columns;
  const filesCapped = useAutoLoad(cq, wantMore, scanCeiling);
  const mediaCapped = useAutoLoad(media, wantMore, scanCeiling);
  const capped = filesCapped || mediaCapped;
  const scanned = cq.loadedCount + (withArtifacts ? media.loadedCount : 0);
  // WHY: on real evidence the scan waits for a scroll once the screen is full, and 불러오는 중 read as a stall.
  const fetching = cq.isFetching || (withArtifacts && media.isFetching);
  const paging =
    fetching ||
    (cq.canLoadMore && !filesCapped && !cq.error) ||
    (withArtifacts && media.canLoadMore && !mediaCapped && !media.error);
  const moreRows = cq.canLoadMore || (withArtifacts && media.canLoadMore);
  // Raise the ceiling AND fetch now: the scan otherwise waits for the viewport to reach the end, so
  // a click while looking at the top showed "불러오는 중…" and fetched nothing until a scroll.
  const loadMoreAll = () => {
    setExtraRows((rows) => rows + THUMB_LOAD_MORE_PAGES * PAGE_SIZE);
    if (filesCapped) cq.loadMore();
    if (mediaCapped) media.loadMore();
  };

  // Move DOM focus onto the target tile once it is rendered (tiles are virtualized).
  useEffect(() => {
    if (pendingFocus.current === null) return;
    const el = scrollRef.current?.querySelector<HTMLElement>(`[data-thumb-index="${pendingFocus.current}"]`);
    if (el) {
      pendingFocus.current = null;
      el.focus();
    }
  });

  const publish = (row: GridRow | undefined) => {
    if (!row || !runId) return;
    const same =
      target?.runId === runId &&
      target.preferredMode === "image" &&
      encodeRowRef(target.ref) === encodeRowRef(row.ref);
    if (same) return;
    publishFocusedRow(row, buildViewerTarget(runId, row, "image"));
  };

  const focusTile = (index: number) => {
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
    const index = Number(event.currentTarget.dataset.thumbIndex ?? activeIndex);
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
    publish(row);
  };

  const onOpen = (index: number) => {
    publish(sorted[index]);
    requestFocus();
  };

  const onFocus = (index: number) => {
    setActive(index);
    publish(sorted[index]);
  };

  const selectedRows = useMemo(
    () => sorted.filter((r) => selectedKeys.has(r.rowKey)),
    [sorted, selectedKeys],
  );
  // Shell review tools (같은 해시 행에 태그 전파, digit tag keys) act on this selection too, and
  // J / K from the viewer walk the gallery: with a picture open big, the next key is the next
  // picture. Without moveFocus those keys were disabled here ("행 목록이 열려 있지 않습니다").
  const sourceRef = useRef({
    selectedRows,
    cq,
    sorted,
    activeIndex,
    canLoadMore: false,
    select,
    moveTo: (_: number, __: boolean) => {},
  });
  sourceRef.current = {
    selectedRows,
    cq,
    sorted,
    activeIndex,
    // Unscanned rows remain: a stop at the loaded end must not announce "none left".
    canLoadMore: cq.canLoadMore || (withArtifacts && media.canLoadMore),
    select,
    moveTo: (index: number, domFocus: boolean) => {
      setActive(index);
      if (domFocus) pendingFocus.current = index;
      virtualizer.scrollToIndex(Math.floor(index / columns), { align: "auto" });
      publish(sorted[index]);
    },
  };
  useEffect(
    () =>
      registerRowSource({
        getSelectedRows: () => sourceRef.current.selectedRows,
        getFocusedRow: () => sourceRef.current.sorted[sourceRef.current.activeIndex],
        patchRows: (keys, patch) => sourceRef.current.cq.patchRows(keys, patch),
        refetch: () => sourceRef.current.cq.refetch(),
        moveFocus: (request) => {
          const { sorted: rows, activeIndex: from, moveTo, canLoadMore } = sourceRef.current;
          const target = rowFocusTarget(request, from, rows.length, (i) => rows[i]);
          if (target === "end") return canLoadMore ? "unloaded" : "end";
          if (target === "unloaded") return target;
          moveTo(target, request.domFocus);
          return "moved";
        },
        // A judged selection is done: the verdict flow clears (or trims) it before moving on, so
        // the next R / X acts on the picture on screen, not the batch just judged.
        clearSelection: () => sourceRef.current.select([]),
        setSelection: (keys) => sourceRef.current.select(keys),
        isShown: (key) => sourceRef.current.sorted.some((row) => row.rowKey === key),
      }),
    [],
  );
  // Examiner protection (AXIOM E3): blurred thumbnails, Shift+B / toolbar toggle, kept across reloads.
  const mediaBlur = useViewPrefs((s) => s.mediaBlur);
  const thumbsOff = useThumbsOff((s) => s.reason);

  if (cq.error && cq.loadedCount === 0) {
    return (
      <ErrorState message={`썸네일을 불러오지 못했습니다. ${errorText(cq.error)}`} onRetry={cq.refetch} />
    );
  }
  if (cq.isLoading) return <LoadingCard label="썸네일을 불러오는 중…" />;
  if (allSorted.length === 0) {
    if (paging) {
      return <LoadingCard label={`이미지를 찾는 중… (${scanned.toLocaleString("ko-KR")}행 검사)`} />;
    }
    if (cq.error) {
      return (
        <ErrorState message={`행을 더 불러오지 못했습니다. ${errorText(cq.error)}`} onRetry={cq.refetch} />
      );
    }
    return (
      <EmptyState
        title={
          moreRows
            ? `검사한 ${scanned.toLocaleString("ko-KR")}행에는 썸네일로 표시할 이미지가 없습니다.`
            : "이 노드에는 썸네일로 표시할 이미지가 없습니다."
        }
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
  const activeName = activeRow
    ? (activeRow.sourcePath ?? activeRow.title).split(/[\\/]/).pop() || activeRow.title
    : "";
  const togglePanel = (mode: MediaPanelMode) => {
    const next = panel === mode ? null : mode;
    setPanel(next);
    announce(
      next ? `${MEDIA_PANEL_LABELS[mode]} 패널을 엽니다` : `${MEDIA_PANEL_LABELS[mode]} 패널을 닫았습니다`,
    );
  };
  const narrowTo = (set: MediaSet | null) => {
    setNarrow(set);
    // Keep the tile the examiner was on when it is part of the new set.
    setActive(narrowedActiveIndex(shown, set, activeRow?.sourcePath));
    announce(
      set ? `격자를 ${set.label} ${set.paths.length}건으로 좁혔습니다` : "격자에 모든 이미지를 표시합니다",
    );
  };
  const selectSet = (set: MediaSet) => {
    const wanted = new Set(set.paths.map(mediaPathKey));
    const keys = shown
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
    <DisabledReason key={mode} reason={needsImage && !activeRow ? NO_ACTIVE_IMAGE_REASON : undefined}>
      <button
        type="button"
        className="view-link"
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
          이미지 {sorted.length.toLocaleString("ko-KR")}건{moreRows && !narrow ? " 이상" : ""}
          {fetching ? " · 불러오는 중…" : ""}
        </span>
        {unreadable ? (
          <button
            type="button"
            className="view-link"
            data-testid="thumb-unreadable-toggle"
            aria-pressed={showUnreadable}
            onClick={() => setShowUnreadable(!showUnreadable)}
          >
            아이콘·읽을 수 없는 이미지 {unreadable.toLocaleString("ko-KR")}개{" "}
            {showUnreadable ? "숨기기" : "보기"}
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
        <label className="view-field">
          사진 크기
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
          <button type="button" className="view-link" onClick={loadMoreAll}>
            더 불러오기
          </button>
        ) : null}
        <MediaBlurToggle />
        {panelButton("related", true)}
        {panelButton("similar", true)}
        {panelButton("groups", false)}
        {narrow ? (
          <span className="media-narrow" data-testid="media-narrow">
            격자: {narrow.label} ({sorted.length.toLocaleString("ko-KR")}건 표시)
            <button type="button" className="view-link" onClick={() => narrowTo(null)}>
              모두 보기
            </button>
          </span>
        ) : null}
        <RelatedMediaBadge
          runId={runId ?? null}
          path={activeRow?.sourcePath ?? null}
          name={
            activeRow ? (activeRow.sourcePath ?? activeRow.title).split(/[\\/]/).pop() || activeRow.title : ""
          }
        />
      </div>
      <PageErrorNote error={cq.error} onRetry={cq.refetch} />
      {thumbsOff ? (
        <p className="explorer-note" role="status" data-testid="thumbs-off">
          {thumbsOff} 지금은 원본 이미지를 그대로 불러와 표시합니다.
        </p>
      ) : null}
      {panel && runId ? (
        <div id={panelId}>
          <MediaExplorerPanel
            // Another run: its camera / date groups and the picked group start over.
            key={runId}
            runId={runId}
            mode={panel}
            activePath={activeRow?.sourcePath ?? null}
            activeRefId={activeRefId}
            activeName={activeName}
            loadedKeys={loadedKeys}
            onNarrow={narrowTo}
            onSelect={selectSet}
            onFocusPath={focusPath}
            onOpenRecord={openRecord}
          />
        </div>
      ) : null}
      <SelectionBar runId={runId} rows={selectedRows} patchRows={cq.patchRows} onClear={() => select([])} />
      {sorted.length === 0 ? (
        <p className="explorer-note" data-testid="media-narrow-empty">
          이 묶음의 이미지가 아직 격자에 불러와지지 않았습니다. "모두 보기"로 돌아가거나 더 불러오세요.
        </p>
      ) : null}
      <div
        ref={scrollRef}
        className="thumb-scroll"
        role="grid"
        aria-label={`썸네일 격자, 이미지 ${sorted.length}개`}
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
