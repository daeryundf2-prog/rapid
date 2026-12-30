import type { GridRow } from "../../contracts/collection";
import { type MediaSet, mediaPathKey } from "../explorers/MediaExplorerPanel";
import { cachedPicture } from "./cachedPicture";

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

export function tileIndexForPath(rows: readonly GridRow[], path: string): number {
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

/** WHY: evidence: a row without a picture that could be read is not counted as one. */
export function isUnreadablePicture(row: GridRow): boolean {
  return row.artifactType === UNREADABLE_TYPE || cachedPicture(row)?.picture === null;
}

export function isFolded(row: GridRow): boolean {
  if (isUnreadablePicture(row)) return true;
  // WHY: evidence: a 96 px thumbnail is all that may be left of a deleted photo; only the icon caches hold icons.
  const cached = cachedPicture(row);
  if (cached) return cached.icon;
  const details = row.fields.details as Record<string, unknown> | undefined;
  const width = details?.width;
  const height = details?.height;
  return typeof width === "number" && typeof height === "number" && Math.max(width, height) < ICON_MAX_SIDE;
}
