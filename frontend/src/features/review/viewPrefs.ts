import { create } from "zustand";
import { readStored, writeStored } from "../../state/storage";

export const MEDIA_BLUR_KEY = "rapidtriage.mediaBlur";
export const THUMB_SIZE_KEY = "rapidtriage.thumbSize";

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
  mediaBlur: boolean;
  thumbSize: ThumbSizeName;
  setMediaBlur: (on: boolean) => void;
  setThumbSize: (name: ThumbSizeName) => void;
}

export const useViewPrefs = create<ViewPrefs>((set) => ({
  mediaBlur: readFlag(MEDIA_BLUR_KEY),
  thumbSize: readThumbSize(),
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
    mediaBlur: readFlag(MEDIA_BLUR_KEY),
    thumbSize: readThumbSize(),
  });
}
