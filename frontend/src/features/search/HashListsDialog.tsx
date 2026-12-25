import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, type KeyboardEvent, useEffect, useId, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import {
  deleteHashList,
  type HashList,
  type HashListLabel,
  type UploadedHashList,
  uploadHashList,
} from "../../api/hashLists";
import { ToneChip } from "../../components/ToneChip";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { ErrorText } from "../case/ErrorText";
import { Modal } from "../case/Modal";
import { messageOf } from "../case/messageOf";
import { ReasonButton } from "../case/ReasonButton";
import { useSearchState } from "../case/searchState";
import { formatCount } from "../grid/gridUtils";
import { reviewerLabel } from "../review/author";
import { HashCoverageNote } from "./HashCoverageNote";
import { HASH_LISTS_KEY, hashListsQuery, searchHashList, setHashListHidden } from "./hashLists";

const ALGORITHM_LABEL: Record<string, string> = { md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" };
const FORMAT_LABEL: Record<string, string> = { text: "텍스트", csv: "CSV", "nsrl-rds-csv": "NSRL" };
const KNOWN_GOOD = "알려진 정상 목록";
const WANTED = "찾는 목록";

const kindOf = (list: HashList) => (list.label === "known-good" ? KNOWN_GOOD : WANTED);
const formatOf = (list: HashList) => FORMAT_LABEL[list.format] ?? list.format;
const countsOf = (list: HashList) =>
  Object.entries(list.count_by_algorithm)
    .map(([algorithm, count]) => `${ALGORITHM_LABEL[algorithm] ?? algorithm} ${formatCount(count)}개`)
    .join(", ");

function UploadResult({ list }: { list: UploadedHashList }) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => ref.current?.focus(), []);
  const partial = list.rejected_count > 0;
  return (
    <section
      ref={ref}
      tabIndex={-1}
      aria-label="올린 결과"
      className="case-field"
      data-testid="hash-upload-result"
    >
      <p className="case-label">
        <ToneChip tone={partial ? "warn" : "ok"}>{partial ? "일부만 읽음" : "모두 읽음"}</ToneChip>{" "}
        {list.name}
      </p>
      <p className="case-help">
        읽은 해시(중복 제외): {countsOf(list)} · 형식: {formatOf(list)}
      </p>
      {partial ? (
        <details>
          <summary>목록에 넣지 못한 줄 {formatCount(list.rejected_count)}개</summary>
          {list.rejected_count > list.rejected_lines.length ? (
            <p className="case-help">처음 {formatCount(list.rejected_lines.length)}줄만 보여 줍니다.</p>
          ) : null}
          <table className="data-table is-dense dash-table" aria-label="목록에 넣지 못한 줄">
            <thead>
              <tr>
                <th scope="col">줄 번호</th>
                <th scope="col">이유</th>
                <th scope="col">내용</th>
              </tr>
            </thead>
            <tbody>
              {list.rejected_lines.map((row) => (
                <tr key={row.line}>
                  <td>{formatCount(row.line)}</td>
                  <td>{row.reason}</td>
                  <td className="break-all">{row.text ?? "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      ) : null}
    </section>
  );
}

function UploadForm({
  onDone,
  onCancel,
}: {
  onDone: (list: UploadedHashList) => void;
  onCancel: () => void;
}) {
  const id = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const pickRef = useRef<HTMLButtonElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [label, setLabel] = useState<HashListLabel | null>(null);
  useEffect(() => pickRef.current?.focus(), []);
  const upload = useMutation({
    mutationFn: (body: { file: File; name: string; label: HashListLabel }) =>
      uploadHashList(body.file, body.name, body.label),
    onSuccess: onDone,
  });
  const reason = upload.isPending
    ? "올리는 중입니다"
    : !file
      ? "파일을 고르세요"
      : !name.trim()
        ? "목록 이름을 입력하세요"
        : !label
          ? "목록 종류를 고르세요"
          : undefined;
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!reason && file && label) upload.mutate({ file, name: name.trim(), label });
  };
  const kinds: ReadonlyArray<{ value: HashListLabel; title: string; help: string }> = [
    { value: "known-good", title: KNOWN_GOOD, help: "검색 결과에서 숨길 파일입니다. 예: NSRL" },
    { value: "custom", title: WANTED, help: "증거에 있는지 찾아볼 파일입니다." },
  ];
  return (
    <form
      className="wizard-panel"
      aria-label="해시 목록 올리기"
      onSubmit={onSubmit}
      onKeyDown={(event: KeyboardEvent) => {
        if (event.key !== "Escape") return;
        event.stopPropagation();
        onCancel();
      }}
    >
      <div className="case-field">
        <span className="case-label">파일</span>
        <div className="case-option">
          <button
            ref={pickRef}
            type="button"
            className="button"
            aria-describedby={`${id}-file-name ${id}-file-help`}
            onClick={() => {
              if (!fileRef.current) return;
              fileRef.current.value = "";
              fileRef.current.click();
            }}
          >
            파일 고르기…
          </button>
          <span id={`${id}-file-name`} className="break-all">
            {file?.name ?? "고른 파일이 없습니다"}
          </span>
        </div>
        <input
          ref={fileRef}
          type="file"
          hidden
          aria-label="올릴 파일"
          accept=".txt,.csv,text/plain,text/csv"
          onChange={(event) => {
            const chosen = event.target.files?.[0];
            if (!chosen) return;
            const suggested = (item: File | null) => item?.name.replace(/\.[^.]+$/, "") ?? "";
            setName((current) =>
              current === "" || current === suggested(file) ? suggested(chosen) : current,
            );
            setFile(chosen);
          }}
        />
        <p id={`${id}-file-help`} className="case-help">
          한 줄에 해시가 하나씩 있는 텍스트, CSV, NSRL 파일. MD5, SHA-1, SHA-256을 읽습니다. 50 MB까지.
        </p>
      </div>
      <div className="case-field">
        <label htmlFor={`${id}-name`}>목록 이름</label>
        <input
          id={`${id}-name`}
          type="text"
          value={name}
          maxLength={200}
          onChange={(event) => setName(event.target.value)}
        />
      </div>
      <fieldset className="case-field">
        <legend>목록 종류</legend>
        {kinds.map((kind) => (
          <label key={kind.value} className="case-option">
            <input
              type="radio"
              name={`${id}-kind`}
              value={kind.value}
              checked={label === kind.value}
              onChange={() => setLabel(kind.value)}
            />
            <span>
              {kind.title} <span className="case-help">{kind.help}</span>
            </span>
          </label>
        ))}
      </fieldset>
      {upload.error ? <ErrorText key={upload.submittedAt}>{messageOf(upload.error)}</ErrorText> : null}
      <div className="case-actions">
        <button type="button" className="button" onClick={onCancel}>
          취소
        </button>
        <ReasonButton type="submit" className="button primary" reason={reason}>
          올리기
        </ReasonButton>
      </div>
    </form>
  );
}

function DeleteConfirm({
  list,
  onDone,
  onCancel,
}: {
  list: HashList;
  onDone: () => void;
  onCancel: () => void;
}) {
  const cancelRef = useRef<HTMLButtonElement>(null);
  useEffect(() => cancelRef.current?.focus(), []);
  const remove = useMutation({ mutationFn: () => deleteHashList(list.id), onSuccess: onDone });
  return (
    <fieldset
      className="case-field"
      onKeyDown={(event) => {
        if (event.key !== "Escape") return;
        event.stopPropagation();
        onCancel();
      }}
    >
      <legend>해시 목록 지우기 확인</legend>
      <p className="case-help">
        '{list.name}' 목록을 지울까요? 모든 케이스에서 없어지고, 이 목록으로 한 검색은 다시 열 수 없습니다.
        증거와 판정은 바뀌지 않습니다.
      </p>
      {remove.error ? (
        <ErrorText key={remove.submittedAt}>지우지 못했습니다. {messageOf(remove.error)}</ErrorText>
      ) : null}
      <div className="case-actions">
        <button ref={cancelRef} type="button" className="button" onClick={onCancel}>
          취소
        </button>
        <ReasonButton
          className="button danger"
          reason={remove.isPending ? "지우는 중입니다" : undefined}
          onClick={() => remove.mutate()}
        >
          지우기
        </ReasonButton>
      </div>
    </fieldset>
  );
}

function HashListRow({
  list,
  runId,
  onClose,
  onDelete,
}: {
  list: HashList;
  runId: string | null;
  onClose: () => void;
  onDelete: () => void;
}) {
  const { timezone } = useTimezone();
  const hidden = useSearchState((s) => s.options.hideHashLists.includes(list.id));
  const noRun = runId ? undefined : "열린 케이스가 없습니다";
  const onHide = () => {
    setHashListHidden(list.id, !hidden);
    announce(
      hidden
        ? `${list.name} 목록의 파일을 다시 보여 줍니다.`
        : `${list.name} 목록의 파일을 검색 결과에서 숨깁니다.`,
    );
  };
  return (
    <tr>
      <th scope="row">{list.name}</th>
      <td>{kindOf(list)}</td>
      <td>
        {countsOf(list)}
        {list.rejected_count > 0 ? (
          <>
            <br />
            일부만 읽음 (빠진 줄 {formatCount(list.rejected_count)}개)
          </>
        ) : null}
      </td>
      <td>{formatOf(list)}</td>
      <td>{formatTimestamp(list.created_at, timezone, { precision: "minute" })}</td>
      <td>{reviewerLabel(list.uploaded_by)}</td>
      <td>
        <div className="case-actions">
          <DisabledReason reason={noRun}>
            {list.label === "known-good" ? (
              <button
                type="button"
                className="button"
                aria-label={`${list.name} 목록의 파일을 검색에서 숨기기`}
                aria-pressed={hidden}
                onClick={onHide}
              >
                검색에서 숨기기
              </button>
            ) : (
              <button
                type="button"
                className="button"
                aria-label={`${list.name} 목록으로 찾기`}
                onClick={() => {
                  if (!runId) return;
                  searchHashList(runId, list);
                  onClose();
                }}
              >
                이 목록으로 찾기
              </button>
            )}
          </DisabledReason>
          <button
            type="button"
            className="button ghost"
            aria-label={`${list.name} 목록 지우기`}
            onClick={onDelete}
          >
            지우기
          </button>
        </div>
      </td>
    </tr>
  );
}

type Task = { readonly kind: "upload" } | { readonly kind: "delete"; readonly list: HashList };

export function HashListsDialog({ runId, onClose }: { runId: string | null; onClose: () => void }) {
  const queryClient = useQueryClient();
  const lists = useQuery(hashListsQuery());
  const [task, setTask] = useState<Task | null>(null);
  const [result, setResult] = useState<UploadedHashList | null>(null);
  const uploadButton = useRef<HTMLButtonElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const [cancelled, setCancelled] = useState(0);
  useEffect(() => {
    if (cancelled === 0) return;
    (opener.current?.isConnected ? opener.current : uploadButton.current)?.focus();
  }, [cancelled]);
  const begin = (next: Task) => {
    opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setResult(null);
    setTask(next);
  };
  const stop = () => {
    setTask(null);
    setCancelled((count) => count + 1);
  };
  const refresh = () => queryClient.invalidateQueries({ queryKey: [HASH_LISTS_KEY] });
  const onUploaded = (list: UploadedHashList) => {
    setTask(null);
    setResult(list);
    void refresh();
    announce(
      list.rejected_count > 0
        ? `${list.name} 목록을 일부만 읽었습니다. ${countsOf(list)}. 넣지 못한 줄 ${formatCount(list.rejected_count)}개.`
        : `${list.name} 목록을 올렸습니다. ${countsOf(list)}.`,
    );
  };
  const onDeleted = (list: HashList) => {
    setHashListHidden(list.id, false);
    queryClient.setQueryData<HashList[]>([HASH_LISTS_KEY], (old) =>
      old?.filter((item) => item.id !== list.id),
    );
    opener.current = null;
    stop();
    void refresh();
    announce(`${list.name} 목록을 지웠습니다.`);
  };
  return (
    <Modal
      title="해시 목록"
      wide
      onClose={onClose}
      footer={
        <>
          <button type="button" className="button" onClick={onClose}>
            닫기
          </button>
          {task?.kind === "upload" ? null : (
            <button
              ref={uploadButton}
              type="button"
              className="button primary"
              onClick={() => begin({ kind: "upload" })}
            >
              해시 목록 올리기
            </button>
          )}
        </>
      }
    >
      {result ? <UploadResult key={result.id} list={result} /> : null}
      {lists.isPending ? <p aria-busy="true">해시 목록을 불러오는 중…</p> : null}
      {lists.error ? (
        <div className="case-field">
          <ErrorText key={lists.errorUpdatedAt}>
            해시 목록을 불러오지 못했습니다. {messageOf(lists.error)}
          </ErrorText>
          <div className="case-actions">
            <button type="button" className="button" onClick={() => void lists.refetch()}>
              다시 시도
            </button>
          </div>
        </div>
      ) : null}
      {lists.data?.length === 0 ? (
        <p className="case-help">
          올린 해시 목록이 없습니다. 알려진 정상 파일을 숨기거나 찾는 파일이 있는지 볼 때 목록을 올리세요.
        </p>
      ) : null}
      {lists.data?.length ? (
        <>
          <table className="data-table is-dense dash-table" aria-label="올린 해시 목록">
            <thead>
              <tr>
                <th scope="col">이름</th>
                <th scope="col">종류</th>
                <th scope="col">해시 수</th>
                <th scope="col">형식</th>
                <th scope="col">올린 시각</th>
                <th scope="col">올린 사람</th>
                <th scope="col">
                  <span className="visually-hidden">동작</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {lists.data.map((list) => (
                <HashListRow
                  key={list.id}
                  list={list}
                  runId={runId}
                  onClose={onClose}
                  onDelete={() => begin({ kind: "delete", list })}
                />
              ))}
            </tbody>
          </table>
          <HashCoverageNote runId={runId} className="case-help" />
        </>
      ) : null}
      {task?.kind === "delete" ? (
        <DeleteConfirm
          key={task.list.id}
          list={task.list}
          onDone={() => onDeleted(task.list)}
          onCancel={stop}
        />
      ) : null}
      {task?.kind === "upload" ? <UploadForm onDone={onUploaded} onCancel={stop} /> : null}
    </Modal>
  );
}
