/**
 * WHY: format: entries of the Windows thumbnail and icon caches (thumbcache_*.db) as pictures. The bytes lie inside the cache file; a
 * row says where, and whether the parser could read them as a picture.
 */

import type { EmbeddedPictureRef } from "../../api/viewer";
import type { GridRow } from "../../contracts/collection";
import { CACHED_PICTURE_TYPE } from "../../router";

export const CACHED_PICTURE_KIND = "windows-system";

export interface CachedPicture {
  /** WHY: evidence: null when the entry holds no picture or none that could be read, and then `reason` says so. */
  picture: EmbeddedPictureRef | null;
  reason: string;
  icon: boolean;
}

const NO_PICTURE = "그림 없음";
const UNREAD = "그림으로 읽지 못함";
const REASONS: Readonly<Record<string, string>> = {
  "no-data": NO_PICTURE,
  "decoder-unavailable": "썸네일 꺼짐(Pillow 없음)",
  "decoder-pixel-limit": "그림이 너무 큼",
  "data-exceeds-preview-limit": "그림이 너무 큼",
  "beyond-scan-window": "캐시 파일이 커서 여기까지 읽지 않음",
};

export function cachedPicture(row: GridRow): CachedPicture | null {
  if (row.artifactType !== CACHED_PICTURE_TYPE || !row.sourcePath) return null;
  const details = (row.fields.details ?? {}) as Record<string, unknown>;
  const { data_offset: offset, data_size: length, data_sha256: sha256, decode_status: status } = details;
  const icon = details.cache_family === "icon";
  if (
    status !== "decoded" ||
    typeof offset !== "number" ||
    typeof length !== "number" ||
    typeof sha256 !== "string" ||
    length < 1 ||
    sha256.length !== 64
  ) {
    return { picture: null, reason: REASONS[String(status)] ?? UNREAD, icon };
  }
  return { picture: { path: row.sourcePath, offset, length, sha256 }, reason: "", icon };
}
