import { useState } from "react";
import { ApiError } from "../../api/client";
import { type CollectionQueryResult, PAGE_SIZE } from "../grid/useCollectionQuery";
import { useAutoLoad } from "./useViewRows";

/**
 * Rows scanned automatically while looking for images (then "더 불러오기"). An examiner going
 * through a phone's pictures has tens of thousands of them, so the scan runs far past the first
 * screens; "더 불러오기" then pulls a block at a time rather than one page per click.
 */
const THUMB_AUTOLOAD_PAGES = 48;

export const THUMB_AUTOLOAD_ROWS = THUMB_AUTOLOAD_PAGES * PAGE_SIZE;

/** Pages one "더 불러오기" click pulls (a click per 250 rows was dozens of clicks for 10,000). */
const THUMB_LOAD_MORE_PAGES = 8;

export function useThumbScan(
  cq: CollectionQueryResult,
  media: CollectionQueryResult,
  withArtifacts: boolean,
  wantMore: boolean,
) {
  // "더 불러오기" raises the automatic scan's ceiling by a block, so one click pulls
  // THUMB_LOAD_MORE_PAGES pages instead of one: ten thousand pictures used to be dozens of clicks.
  const [extraRows, setExtraRows] = useState(0);
  const scanCeiling = THUMB_AUTOLOAD_ROWS + extraRows;
  const filesCapped = useAutoLoad(cq, wantMore, scanCeiling);
  const mediaCapped = useAutoLoad(media, wantMore, scanCeiling);
  const capped = filesCapped || mediaCapped;
  const scanned = cq.loadedCount + (withArtifacts ? media.loadedCount : 0);
  // WHY: on real evidence the scan waits for a scroll once the screen is full, and 불러오는 중 read as a stall.
  const fetching = cq.isFetching || (withArtifacts && media.isFetching);
  // WHY: evidence view: A failed page stops the automatic scan (useAutoLoad), so rows left behind it are not on their way.
  const paging =
    fetching ||
    (cq.canLoadMore && !filesCapped && !cq.error) ||
    (withArtifacts && media.canLoadMore && !mediaCapped && !media.error);
  // WHY: the artifacts endpoint answers 422 for a kind the run has no output of; the evidence then has no more pictures there.
  const noMediaOutput = media.error instanceof ApiError && media.error.status === 422;
  const error = cq.error ?? (withArtifacts && !noMediaOutput ? media.error : null);
  const retry = () => {
    if (cq.error) cq.refetch();
    if (withArtifacts && media.error) media.refetch();
  };
  // Raise the ceiling AND fetch now: the scan otherwise waits for the viewport to reach the end, so
  // a click while looking at the top showed "불러오는 중…" and fetched nothing until a scroll.
  const loadMoreAll = () => {
    setExtraRows((rows) => rows + THUMB_LOAD_MORE_PAGES * PAGE_SIZE);
    if (filesCapped) cq.loadMore();
    if (mediaCapped) media.loadMore();
  };
  return { capped, scanned, fetching, paging, error, retry, loadMoreAll };
}
