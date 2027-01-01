import { create } from "zustand";
import { ApiError } from "../../api/client";
import {
  type EmbeddedPictureRef,
  fetchEmbeddedPicture,
  fetchSourceImage,
  fetchSourceThumbnailBlob,
} from "../../api/viewer";
import { DEFAULT_THUMB_SIZE, THUMB_SIZES } from "../review/viewPrefs";
import { errorText } from "../viewer/useAsync";
import { createLimiter } from "./thumbnails";

/** Parallel thumbnail requests (browser + server decode budget). */
export const THUMB_CONCURRENCY = 6;

/** Requested thumbnail edge in px at the default tile size. */
export const THUMB_SIZE = THUMB_SIZES[DEFAULT_THUMB_SIZE].request;

export const thumbSlots = createLimiter(THUMB_CONCURRENCY);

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

/** WHY: evidence: a picture inside a cache file. Nothing else stands in for one that cannot be read: the file around it is no picture. */
export function loadCachedPictureBlob(
  runId: string,
  picture: EmbeddedPictureRef,
  signal: AbortSignal,
  size: number = THUMB_SIZE,
): Promise<Blob> {
  return thumbSlots(signal, () => fetchEmbeddedPicture(runId, picture, size, signal));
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
