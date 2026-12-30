import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { asRows, enc } from "../../api/collections/page";
import { artifactsQueryString } from "../../api/runs";
import { useArtifactRunRevision } from "../../state/hooks";
import { baseName } from "../grid/columns/common";
import { CACHED_PICTURE_KIND } from "./cachedPicture";

const CACHE_FILES = ["thumbnail-cache-file", "icon-cache-file"];
const PAGE = 500;

interface Details {
  thumbcache_entry_profile?: { entries_truncated?: boolean };
}

const isCut = (details: Details | undefined) => details?.thumbcache_entry_profile?.entries_truncated === true;

async function cutCaches(runId: string, signal: AbortSignal): Promise<string[]> {
  const query = artifactsQueryString({
    kind: [CACHED_PICTURE_KIND],
    artifact_type: CACHE_FILES,
    limit: PAGE,
  });
  const answer = await api<{ artifacts?: Record<string, { artifacts?: unknown }> }>(
    `/api/runs/${enc(runId)}/artifacts?${query}`,
    { signal },
  );
  return asRows(answer.artifacts?.[CACHED_PICTURE_KIND]?.artifacts)
    .filter((row) => isCut(row.details as Details | undefined))
    .map((row) => baseName(String(row.path ?? "")));
}

/** WHY: evidence: a very large cache, or one that is cut off, is not read to its end; the pictures there have no row that would say so. */
export function CutCaches({ runId }: { runId: string }) {
  const revision = useArtifactRunRevision(runId);
  const cut = useQuery({
    queryKey: ["cut-caches", runId, revision],
    queryFn: ({ signal }) => cutCaches(runId, signal),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  if (cut.isError) return <> 끝까지 읽지 못한 캐시 파일이 있는지는 확인하지 못했습니다.</>;
  if (!cut.data?.length) return null;
  return (
    <strong>
      {" "}
      캐시 파일 {cut.data.length}개({[...new Set(cut.data)].join(", ")})는 끝까지 읽지 못했습니다. 읽지 못한
      곳의 그림은 여기에 나오지 않습니다.
    </strong>
  );
}
