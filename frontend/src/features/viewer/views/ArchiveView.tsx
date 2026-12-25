import { type ReactNode, useState } from "react";
import { type ArchiveEntryRow, fetchArchiveEntries, type SourcePreview } from "../../../api/viewer";
import { useAsync } from "../useAsync";
import { ViewerSkeleton } from "../ViewerSkeleton";

export const ARCHIVE_PAGE = 200;

/** ZIP times are DOS wall-clock values with no time zone: shown as recorded, never converted. */
export function zipTimeLabel(value: string): string {
  return value ? value.slice(0, 19).replace("T", " ") : "—";
}

/** A member path that wraps after each "/" before it wraps inside a folder or file name. */
function wrappingPath(name: string): ReactNode[] {
  const parts = name.split("/");
  return parts.flatMap((part, index) =>
    // biome-ignore lint/suspicious/noArrayIndexKey: a segment's position in the path is its identity
    index < parts.length - 1 ? [`${part}/`, <wbr key={`${index}-${part}`} />] : [part],
  );
}

/** Said under the member's name: why it does not open, or nothing for an ordinary file. */
export function entryState(entry: ArchiveEntryRow): string {
  if (entry.is_directory) return "폴더";
  if (entry.encrypted) return "암호화됨 · 열 수 없음";
  if (!entry.openable) return entry.refusal_reason;
  return entry.nested_archive ? "압축 파일(바이트만 표시)" : "";
}

interface ArchiveViewProps {
  runId: string;
  preview: SourcePreview;
  onOpenPath: (path: string) => void;
}

/** Korean name of an entry kind (archive_entry.ENTRY_KIND_SUFFIXES). */
export const ENTRY_KIND_LABELS: Readonly<Record<string, string>> = {
  image: "사진",
  video: "영상",
  audio: "소리",
  document: "문서",
  email: "메일",
  executable: "실행 파일",
  database: "데이터베이스",
  archive: "압축",
  folder: "폴더",
  other: "기타",
};

/** A ZIP's members from its central directory; an openable member opens in the viewer like a file. */
export function ArchiveView({ runId, preview, onOpenPath }: ArchiveViewProps) {
  const [offset, setOffset] = useState(0);
  // 안에 뭐가 있나: the name to look for and the kind to keep. Both filter the whole archive on
  // the server, so a name in a 10,000-member ZIP is found without paging through it.
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState("");
  const page = useAsync(`${runId}|${preview.path}|${offset}|${search}|${kind}`, (signal) =>
    fetchArchiveEntries(runId, preview.path, offset, ARCHIVE_PAGE, signal, search, kind),
  );
  const narrow = (next: { search?: string; kind?: string }) => {
    if (next.search !== undefined) setSearch(next.search);
    if (next.kind !== undefined) setKind(next.kind);
    setOffset(0);
  };
  // Keep the same keyed toolbar mounted when the list switches between loading, results and errors.
  const toolbar = (pagination?: ReactNode) => (
    <div className="archive-pager" key="archive-pager">
      <label className="view-field">
        이름으로 찾기
        <input
          type="search"
          data-testid="archive-search"
          value={search}
          placeholder="파일 이름 일부"
          onChange={(event) => narrow({ search: event.target.value })}
        />
      </label>
      {pagination}
    </div>
  );
  if (page.status !== "ok") {
    return (
      <div className="archive-view">
        {toolbar()}
        {page.status === "error" ? (
          <p className="viewer-error">압축 목록을 읽지 못했습니다: {page.error}</p>
        ) : (
          <ViewerSkeleton label="압축 목록 불러오는 중…" shape="table" />
        )}
      </div>
    );
  }
  const { entries, total, has_next: hasNext } = page.data;
  const archiveTotal = page.data.archive_total ?? total;
  const kindCounts = page.data.kind_counts ?? {};
  const encryptedCount = page.data.encrypted_count ?? 0;
  const filtered = Boolean(search || kind);
  if (archiveTotal === 0) return <p className="viewer-empty">압축 파일에 항목이 없습니다.</p>;
  return (
    <div className="archive-view">
      {/* 안에 뭐가 들어 있나: counted over the whole archive, filter or not. Each is a filter. */}
      <div className="archive-kinds" data-testid="archive-kinds">
        <button
          data-testid="archive-view.button.narrow"
          type="button"
          className="viewer-button"
          aria-pressed={kind === ""}
          onClick={() => narrow({ kind: "" })}
        >
          전체 {archiveTotal.toLocaleString("ko-KR")}
        </button>
        {Object.entries(kindCounts)
          .sort((a, b) => b[1] - a[1])
          .map(([id, count]) => (
            <button
              data-testid="archive-view.button.narrow-2"
              key={id}
              type="button"
              className="viewer-button"
              aria-pressed={kind === id}
              onClick={() => narrow({ kind: kind === id ? "" : id })}
            >
              {ENTRY_KIND_LABELS[id] ?? id} {count.toLocaleString("ko-KR")}
            </button>
          ))}
        {encryptedCount ? (
          <span className="archive-encrypted-count">암호화 {encryptedCount.toLocaleString("ko-KR")}개</span>
        ) : null}
      </div>
      {toolbar(
        <>
          <span>
            {filtered
              ? `${total.toLocaleString("ko-KR")}개 / 전체 ${archiveTotal.toLocaleString("ko-KR")}개`
              : `항목 ${total.toLocaleString("ko-KR")}개`}
            {total > entries.length
              ? ` 중 ${(offset + 1).toLocaleString("ko-KR")}–${(offset + entries.length).toLocaleString("ko-KR")}`
              : ""}
          </span>
          {offset > 0 || hasNext ? (
            <>
              <button
                data-testid="archive-view.button.set-offset"
                type="button"
                className="viewer-button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - ARCHIVE_PAGE))}
              >
                이전 {ARCHIVE_PAGE}개
              </button>
              <button
                data-testid="archive-view.button.set-offset-2"
                type="button"
                className="viewer-button"
                disabled={!hasNext}
                onClick={() => setOffset(offset + ARCHIVE_PAGE)}
              >
                다음 {ARCHIVE_PAGE}개
              </button>
            </>
          ) : null}
        </>,
      )}
      {entries.length === 0 ? (
        <p className="viewer-empty" data-testid="archive-no-match">
          조건에 맞는 항목이 없습니다. 이름을 지우거나 "전체"를 누르세요.
        </p>
      ) : null}
      <div className="viewer-table-wrap">
        <table className="viewer-table archive-table">
          <thead>
            <tr>
              <th scope="col">이름</th>
              <th scope="col" className="archive-num">
                크기(바이트)
              </th>
              <th scope="col" className="archive-num">
                압축(바이트)
              </th>
              <th scope="col">수정 시각(ZIP 기록)</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry, index) => (
              // WHY: a ZIP central directory can repeat a member name (archive_entry.py marks it ambiguous), so the name alone is not a unique row key; the entry's position in the listing is.
              // biome-ignore lint/suspicious/noArrayIndexKey: the listing position is the member's identity among repeated names
              <tr key={`${offset + index}:${entry.name}`}>
                <td className="archive-name">
                  {entry.openable ? (
                    <button
                      type="button"
                      className="archive-open"
                      title={`${entry.name} 열기`}
                      onClick={() => onOpenPath(entry.path)}
                    >
                      {wrappingPath(entry.name)}
                    </button>
                  ) : (
                    <span className="archive-closed">{wrappingPath(entry.name)}</span>
                  )}
                  {entryState(entry) ? <span className="archive-state">{entryState(entry)}</span> : null}
                </td>
                <td className="archive-num">
                  {entry.is_directory ? "—" : entry.size.toLocaleString("ko-KR")}
                </td>
                <td className="archive-num">
                  {entry.is_directory ? "—" : entry.compressed_size.toLocaleString("ko-KR")}
                </td>
                <td className="archive-time">{zipTimeLabel(entry.modified_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
