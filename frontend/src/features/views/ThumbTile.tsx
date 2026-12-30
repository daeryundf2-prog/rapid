// biome-ignore-all lint/a11y/useSemanticElements: virtualized ARIA grid of tiles; cells are positioned divs, not a <table>

import { type KeyboardEvent, type MouseEvent, useId, useState } from "react";
import { type EmbeddedPictureRef, isArchiveEntryPath } from "../../api/viewer";
import { VerdictShape } from "../../components/VerdictGlyph";
import type { GridRow } from "../../contracts/collection";
import { shownPath } from "../../state/evidenceView";
import { formatBytes, rowMark } from "../grid/columns/common";
import { useBlobUrl } from "../viewer/useAsync";
import { type CachedPicture, cachedPicture } from "./cachedPicture";
import { DocumentThumb } from "./DocumentThumb";
import { loadCachedPictureBlob, loadPosterBlob, loadThumbBlob } from "./thumbnailBlobs";
import { isDocumentRow, isVideoRow, rowSize, tileName } from "./thumbnails";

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

function CachedThumb({ runId, cached, size }: { runId: string; cached: CachedPicture; size: number }) {
  const { picture } = cached;
  const image = useBlobUrl(
    picture && `cached|${runId}|${size}|${picture.path}|${picture.offset}|${picture.sha256}`,
    (signal) => loadCachedPictureBlob(runId, picture as EmbeddedPictureRef, signal, size),
  );
  const [undecodable, setUndecodable] = useState<string | null>(null);
  if (image.url && image.url !== undecodable) {
    const { url } = image;
    return (
      <img className="thumb-img" src={url} alt="" draggable={false} onError={() => setUndecodable(url)} />
    );
  }
  if (picture && image.status !== "error" && !image.url) {
    return <span className="thumb-placeholder">불러오는 중…</span>;
  }
  return (
    <span className="thumb-placeholder">
      {picture ? "미리 보기 없음" : cached.reason}
      {image.error ? <span className="thumb-reason">{image.error}</span> : null}
    </span>
  );
}

export function Tile({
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
  const markId = useId();
  const name = tileName(row);
  const cached = cachedPicture(row);
  const size = formatBytes(rowSize(row));
  // The grid's verdict (review status, else a 북마크 tag).
  const mark = rowMark(row);
  const video = isVideoRow(row);
  const label = [
    name,
    video ? "영상" : "",
    cached?.reason ?? "",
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
      aria-describedby={isDocumentRow(row) ? markId : undefined}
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
        {cached ? (
          <CachedThumb runId={runId} cached={cached} size={thumbSize} />
        ) : isDocumentRow(row) ? (
          <DocumentThumb runId={runId} path={row.sourcePath ?? ""} size={thumbSize} markId={markId} />
        ) : (
          <Thumb runId={runId} path={row.sourcePath ?? ""} size={thumbSize} video={video} />
        )}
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
        <span className="thumb-name" title={row.sourcePath ? shownPath(row.sourcePath) : name}>
          {name}
        </span>
      </span>
    </div>
  );
}
