import type { EmbeddedPictureRef } from "../../api/viewer";
import { fetchEmbeddedPicture } from "../../api/viewer";
import type { GridRow } from "../../contracts/collection";
import "../review/review.css";
import { useViewPrefs } from "../review/viewPrefs";
import { cachedPicture } from "../views/cachedPicture";
import { useBlobUrl } from "./useAsync";

/** WHY: format: the largest edge the server gives (embedded_picture.MAX_SIZE). */
const SHOWN_SIZE = 1024;

/** WHY: evidence: an entry of a Windows thumbnail cache is shown as the picture it holds, and said not to be the file itself. */
export function CachedPictureNote({ row, runId }: { row: GridRow | null; runId: string }) {
  const cached = row && cachedPicture(row);
  const picture = cached?.picture ?? null;
  const image = useBlobUrl(
    picture && `cached|${runId}|${picture.path}|${picture.offset}|${picture.sha256}`,
    (signal) => fetchEmbeddedPicture(runId, picture as EmbeddedPictureRef, SHOWN_SIZE, signal),
  );
  const blur = useViewPrefs((s) => s.mediaBlur);
  if (!cached) return null;
  return (
    <div
      className="meta-banner cached-picture"
      data-media-blur={blur ? "on" : undefined}
      data-testid="viewer-cached-picture"
    >
      {image.url ? (
        <img className="viewer-media-blurrable" src={image.url} alt="캐시에 남은 작은 그림" />
      ) : (
        <p role="note">
          {!picture
            ? cached.reason
            : image.error
              ? `그림을 불러오지 못했습니다: ${image.error}`
              : "그림을 불러오는 중…"}
        </p>
      )}
      {picture ? (
        <p role="note">
          Windows가 만들어 둔 작은 그림입니다. 원본 파일이 아니며, 어느 파일의 그림인지는 캐시에 적혀 있지
          않습니다.
          {Number((row?.fields.details as Record<string, unknown>)?.cache_size_class) > SHOWN_SIZE
            ? ` 여기에는 ${SHOWN_SIZE} px 이하로 줄여 보여 줍니다.`
            : ""}
        </p>
      ) : null}
    </div>
  );
}
