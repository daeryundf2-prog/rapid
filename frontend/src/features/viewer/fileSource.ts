import type { SourceAddress } from "../../api/viewer";
import type { ViewerTarget } from "../../contracts/viewer";

export const NO_SEARCH_BUILD = "검색 색인 정보를 확인할 수 없습니다. 검색을 다시 실행하세요.";
/** The server resolves a source against the finished run's roots, so a live run's rows wait. */
export const LIVE_SOURCE_PENDING = "원본은 런이 마무리된 뒤 열 수 있습니다.";

export function isIndexedDocument(target: Pick<ViewerTarget, "ref"> | null): boolean {
  return target?.ref.collection === "docs" && target.ref.source === "docs";
}

export function viewerSource(target: ViewerTarget | null): SourceAddress | null {
  if (!target || target.isDirectory) return null;
  if (!isIndexedDocument(target)) return target.sourcePath;
  return target.indexBuildId ? { buildId: target.indexBuildId, locator: target.ref.locator } : null;
}

export function viewerSourceKey(runId: string, source: SourceAddress | null): string | null {
  if (!source) return null;
  return typeof source === "string"
    ? `${runId}|${source}`
    : `${runId}|index:${source.buildId}|${source.locator}`;
}
