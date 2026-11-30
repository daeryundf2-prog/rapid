/**
 * View preferences of the review tools (AXIOM E3), kept across reloads in localStorage
 * (readStored/writeStored never throw: private mode or blocked storage just means the
 * preference does not persist):
 *  - classic split: grid above, details (viewer) below — key `;
 *  - media blur: gallery thumbnails and the viewer's image blurred until hovered/focused — Shift+B.
 *  - thumbnail size: how big a picture is in the 썸네일 grid (보통 · 크게 · 아주 크게).
 */

import { create } from "zustand";
import { readStored, writeStored } from "../../state/storage";

export const CLASSIC_SPLIT_KEY = "rapidtriage.classicSplit";
export const MEDIA_BLUR_KEY = "rapidtriage.mediaBlur";
export const THUMB_SIZE_KEY = "rapidtriage.thumbSize";
/** Classic split: the dragged grid/viewer heights (percentages), like the wide layout's widths. */
export const CLASSIC_LAYOUT_KEY = "rapidtriage.classicSplitLayout";

/** The saved classic split layout ({panel id: percentage}), or null when none / unreadable. */
export function readClassicLayout(): Record<string, number> | null {
  const raw = readStored(CLASSIC_LAYOUT_KEY);
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    const entries = Object.entries(parsed as Record<string, unknown>).filter(
      (entry): entry is [string, number] =>
        typeof entry[1] === "number" && Number.isFinite(entry[1]) && entry[1] > 0,
    );
    return entries.length >= 2 ? Object.fromEntries(entries) : null;
  } catch {
    return null;
  }
}

export function writeClassicLayout(layout: Record<string, number>): void {
  writeStored(CLASSIC_LAYOUT_KEY, JSON.stringify(layout));
}

const readFlag = (key: string) => readStored(key) === "1";

/**
 * Tile edge of the 썸네일 grid. The examiner looking through ten thousand pictures wants them big;
 * the one scanning file names wants them small. The server renders up to 512 px
 * (`api/app/thumbnail.py`), so every step here has a real thumbnail behind it.
 */
export const THUMB_SIZES = {
  보통: { tile: 152, frame: 128, request: 160 },
  크게: { tile: 240, frame: 208, request: 256 },
  "아주 크게": { tile: 376, frame: 336, request: 512 },
} as const;
export type ThumbSizeName = keyof typeof THUMB_SIZES;
export const DEFAULT_THUMB_SIZE: ThumbSizeName = "보통";

function readThumbSize(): ThumbSizeName {
  const raw = readStored(THUMB_SIZE_KEY);
  return raw && raw in THUMB_SIZES ? (raw as ThumbSizeName) : DEFAULT_THUMB_SIZE;
}

interface ViewPrefs {
  classicSplit: boolean;
  mediaBlur: boolean;
  thumbSize: ThumbSizeName;
  setClassicSplit: (on: boolean) => void;
  setMediaBlur: (on: boolean) => void;
  setThumbSize: (name: ThumbSizeName) => void;
}

export const useViewPrefs = create<ViewPrefs>((set) => ({
  classicSplit: readFlag(CLASSIC_SPLIT_KEY),
  mediaBlur: readFlag(MEDIA_BLUR_KEY),
  thumbSize: readThumbSize(),
  setClassicSplit: (on) => {
    writeStored(CLASSIC_SPLIT_KEY, on ? "1" : null);
    set({ classicSplit: on });
  },
  setMediaBlur: (on) => {
    writeStored(MEDIA_BLUR_KEY, on ? "1" : null);
    set({ mediaBlur: on });
  },
  setThumbSize: (name) => {
    writeStored(THUMB_SIZE_KEY, name === DEFAULT_THUMB_SIZE ? null : name);
    set({ thumbSize: name });
  },
}));

/** Tests / a storage change from another tab: re-read the preferences. */
export function reloadViewPrefs(): void {
  useViewPrefs.setState({
    classicSplit: readFlag(CLASSIC_SPLIT_KEY),
    mediaBlur: readFlag(MEDIA_BLUR_KEY),
    thumbSize: readThumbSize(),
  });
}
