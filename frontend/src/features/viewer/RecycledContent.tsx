import { useEffect, useId, useState } from "react";
import { fetchRecycledFolder } from "../../api/viewer";
import type { GridRow } from "../../contracts/collection";
import { formatBytes } from "../grid/columns/common";
import { formatCount } from "../grid/gridUtils";
import { RECYCLE_RECORD } from "./modes";
import { contentNote, recycledBody } from "./recycledBody";
import { RECYCLE_TYPE, useRecycleRecord } from "./recycleRecord";
import { useAsync } from "./useAsync";

const PAGE = 100;

const NOT_THE_CONTENT = new Set(["reused", "incomplete-copy"]);

/** WHY: provenance: the record whose folder was looked into last; coming back from one of its files shows the same page. */
let lastFolder: { place: string; offset: number } | null = null;

type OpenPath = (path: string, caution: string, folderCaution?: string) => void;

/** WHY: evidence: a Recycle Bin record ($I) says what was deleted; the content is in another file ($R), opened from here. */
export function RecycledContent({
  row,
  runId,
  onOpenPath,
}: {
  row: GridRow | null;
  runId: string;
  onOpenPath: OpenPath;
}) {
  if (!row?.sourcePath) return null;
  const known = row.artifactType === RECYCLE_TYPE;
  // WHY: provenance: a search hit or a file row of a $I file has another type; whether it is a record, the artifact row says.
  if (!known && !RECYCLE_RECORD.test(row.sourcePath)) return null;
  const key = [runId, row.ref.collection, row.ref.locator, row.sourcePath].join("|");
  return <Content key={key} place={key} row={row} known={known} runId={runId} onOpenPath={onOpenPath} />;
}

function Content({
  place,
  row,
  known,
  runId,
  onOpenPath,
}: {
  place: string;
  row: GridRow;
  known: boolean;
  runId: string;
  onOpenPath: OpenPath;
}) {
  const [returnedTo, setReturnedTo] = useState(() =>
    lastFolder?.place === place ? lastFolder.offset : null,
  );
  const [open, setOpen] = useState(returnedTo !== null);
  useEffect(() => {
    lastFolder = null;
  }, []);
  const listId = useId();
  const record = useRecycleRecord(row, runId);
  if (!record && !known) return null;
  const body = record ? recycledBody(record.details) : null;

  return (
    <div className="meta-banner recycled-content" data-testid="viewer-recycled">
      {!body ? (
        <p role="note">
          {record === null
            ? "이 삭제 기록의 남은 내용($R)을 확인하지 못했습니다. 휴지통 목록에서 이 기록을 열어 보세요."
            : "남은 내용을 확인하는 중…"}
        </p>
      ) : body.open === null ? (
        <p role="note">{body.reason}</p>
      ) : body.open === "file" ? (
        <p>
          <button type="button" className="button" onClick={() => onOpenPath(body.path, body.caution)}>
            지워진 파일 열기
          </button>{" "}
          {body.caution ? <span role="note">{body.caution}</span> : null}
        </p>
      ) : (
        <>
          <button
            type="button"
            className="button"
            aria-expanded={open}
            aria-controls={listId}
            onClick={() => {
              setReturnedTo(null);
              setOpen(!open);
            }}
          >
            {body.unsure ? "남은 파일" : "지워진 폴더의 파일"} {open ? "접기" : body.unsure ? "찾기" : "보기"}
          </button>{" "}
          {body.caution ? <span role="note">{body.caution}</span> : null}
          <div id={listId}>
            {open ? (
              <FolderFiles
                index={record?.index ?? ""}
                runId={runId}
                caution={body.caution}
                start={returnedTo ?? 0}
                onOpenPath={(path, caution, offset, folderCaution) => {
                  lastFolder = { place, offset };
                  onOpenPath(path, caution, folderCaution);
                }}
              />
            ) : null}
          </div>
        </>
      )}
    </div>
  );
}

function FolderFiles({
  index,
  runId,
  caution,
  start,
  onOpenPath,
}: {
  index: string;
  runId: string;
  caution: string;
  start: number;
  onOpenPath: (path: string, caution: string, offset: number, folderCaution: string) => void;
}) {
  const [offset, setOffset] = useState(start);
  const page = useAsync(`${runId}|${index}|${offset}`, (signal) =>
    fetchRecycledFolder(runId, index, offset, PAGE, signal),
  );
  if (page.status === "error") return <p className="error-text">파일 목록을 읽지 못했습니다: {page.error}</p>;
  if (page.status !== "ok") return <p>파일 목록을 읽는 중…</p>;
  const { files, total, recovered, skipped } = page.data;
  const said = [
    total
      ? `${recovered ? "복구한 파일" : "파일"} ${formatCount(total)}개${
          total > files.length
            ? ` 중 ${formatCount(offset + 1)}~${formatCount(offset + files.length)}번째`
            : ""
        }.`
      : skipped
        ? ""
        : "이 기록에서 남은 파일을 찾지 못했습니다.",
    total && recovered ? "폴더 자체는 휴지통에서도 지워져, 복구하지 못한 파일은 나오지 않습니다." : "",
    skipped ? `링크이거나 열지 못한 폴더 ${formatCount(skipped)}곳은 빠졌습니다.` : "",
  ];
  const openFile = (path: string, content: string) =>
    onOpenPath(
      path,
      [caution, contentNote(content)].filter(Boolean).join(" "),
      offset,
      // WHY: provenance: recovered files of every deleted folder lie side by side, and this record is not about the others.
      recovered ? "" : caution,
    );
  return (
    <>
      <p>{said.filter(Boolean).join(" ")}</p>
      <ul className="recycled-files">
        {files.map((file) => (
          <li key={file.path}>
            <button
              type="button"
              className="viewer-break"
              disabled={NOT_THE_CONTENT.has(file.content)}
              onClick={() => openFile(file.path, file.content)}
            >
              {file.name}
            </button>{" "}
            <span>
              {[file.size === null ? "크기를 읽지 못함" : formatBytes(file.size), contentNote(file.content)]
                .filter(Boolean)
                .join(" · ")}
            </span>
          </li>
        ))}
      </ul>
      {total > PAGE ? (
        <p>
          <button
            type="button"
            className="button"
            disabled={offset === 0}
            onClick={() => setOffset(offset - PAGE)}
          >
            이전
          </button>{" "}
          <button
            type="button"
            className="button"
            disabled={offset + PAGE >= total}
            onClick={() => setOffset(offset + PAGE)}
          >
            다음
          </button>
        </p>
      ) : null}
    </>
  );
}
