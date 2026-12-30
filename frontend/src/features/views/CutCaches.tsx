import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { asRows, enc, type RawRow } from "../../api/collections/page";
import { artifactsQueryString } from "../../api/runs";
import { useArtifactRunRevision } from "../../state/hooks";
import { baseName } from "../grid/columns/common";
import { CACHED_PICTURE_KIND } from "./cachedPicture";

const CACHE_FILES = ["thumbnail-cache-file", "icon-cache-file"];
const PAGE = 500;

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
    .filter((row) => (row.details as RawRow | undefined)?.thumbcache_entry_profile)
    .filter((row) => {
      const profile = (row.details as RawRow).thumbcache_entry_profile as RawRow;
      return profile.entries_truncated === true || profile.scan_truncated === true;
    })
    .map((row) => baseName(String(row.path ?? "")));
}

/** WHY: evidence: only the first part of a very large cache is read; the pictures behind it have no row that would say so. */
export function CutCaches({ runId }: { runId: string }) {
  const revision = useArtifactRunRevision(runId);
  const cut = useQuery({
    queryKey: ["cut-caches", runId, revision],
    queryFn: ({ signal }) => cutCaches(runId, signal),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  if (cut.isError) return <> 앞부분만 읽은 캐시 파일이 있는지는 확인하지 못했습니다.</>;
  if (!cut.data?.length) return null;
  return (
    <strong>
      {" "}
      캐시 파일 {cut.data.length}개({[...new Set(cut.data)].join(", ")})는 커서 앞부분만 읽었습니다. 뒤에 든
      그림은 여기에 나오지 않습니다.
    </strong>
  );
}
