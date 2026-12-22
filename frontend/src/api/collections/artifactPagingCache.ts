import { artifactRunRevision } from "../../state/slices/runs";
import { useAppStore } from "../../state/store";

interface ArtifactPagingCache {
  revision: string | null;
  counts?: { at: number; counts: [string, number][] };
  /** WHY: each filtered listing resumes from its own cursor, so a page at a given offset keeps its source record order. */
  cursors: Map<string, Map<number, string>>;
}

export const MAX_ARTIFACT_PAGING_CACHES = 20;

export const MAX_CURSOR_QUERIES_PER_RUN = 50;

export const MAX_CURSORS_PER_QUERY = 200;

const artifactPagingCaches = new Map<string, ArtifactPagingCache>();

export function artifactPagingCache(runId: string): ArtifactPagingCache {
  const revision = artifactRunRevision(useAppStore.getState(), runId);
  const cached = artifactPagingCaches.get(runId);
  if (cached && cached.revision === revision) {
    artifactPagingCaches.delete(runId);
    artifactPagingCaches.set(runId, cached);
    return cached;
  }
  if (cached) {
    artifactPagingCaches.delete(runId);
  } else if (artifactPagingCaches.size >= MAX_ARTIFACT_PAGING_CACHES) {
    const oldest = artifactPagingCaches.keys().next().value;
    if (oldest !== undefined) artifactPagingCaches.delete(oldest);
  }
  const cache: ArtifactPagingCache = { revision, cursors: new Map() };
  artifactPagingCaches.set(runId, cache);
  return cache;
}

export function artifactPagingCacheStats(): { runs: number; cursorQueries: number } {
  let cursorQueries = 0;
  for (const cache of artifactPagingCaches.values()) cursorQueries += cache.cursors.size;
  return { runs: artifactPagingCaches.size, cursorQueries };
}

export function resetArtifactCountsCache(runId?: string): void {
  if (runId === undefined) artifactPagingCaches.clear();
  else artifactPagingCaches.delete(runId);
}

/** The cursors of one filtered listing (LRU per run), created on first use. */
export function listingCursors(runId: string, key: string): Map<number, string> {
  const listings = artifactPagingCache(runId).cursors;
  const existing = listings.get(key);
  if (existing) {
    listings.delete(key);
    listings.set(key, existing);
    return existing;
  }
  if (listings.size >= MAX_CURSOR_QUERIES_PER_RUN) {
    const oldestKey = listings.keys().next().value;
    if (oldestKey !== undefined) listings.delete(oldestKey);
  }
  const cursors = new Map<number, string>();
  listings.set(key, cursors);
  return cursors;
}

export function rememberCursor(cursors: Map<number, string>, position: number, cursor: string): void {
  if (!cursors.has(position) && cursors.size >= MAX_CURSORS_PER_QUERY) {
    const oldest = cursors.keys().next().value;
    if (oldest !== undefined) cursors.delete(oldest);
  }
  cursors.set(position, cursor);
}
