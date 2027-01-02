import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useEffect, useId, useState } from "react";
import { announce } from "../../a11y";
import {
  type CaseFileLeftOut,
  type CaseFileMove,
  cancelCaseFile,
  currentCaseFile,
  exportCaseFile,
  importCaseFile,
  inspectCaseFile,
  placeEvidence,
  planCaseFile,
} from "../../api/caseFiles";
import { ApiError } from "../../api/client";
import { typedPath } from "../../utils/pathText";
import { navigate } from "../tree/adapter";
import { formatBytes } from "../tree/model/evidence";
import { BrowsePanel } from "./BrowsePanel";
import { ErrorText } from "./ErrorText";
import { timeLeft } from "./integrity";
import { Modal } from "./Modal";
import { messageOf } from "./messageOf";
import { ReasonButton } from "./ReasonButton";

const KEY = ["case-file"];
const [SWELLS, SWELLS_FROM] = [200, 1024 ** 3];
const HASH_NOTE =
  "SHA-256은 파일이 손상되었는지 확인하는 값입니다. 누가 만들었는지를 증명하지는 않으므로, 값은 전화처럼 파일과 다른 길로 전하세요.";

function useMove(kind: "export" | "import") {
  const queryClient = useQueryClient();
  const [startedId, setStartedId] = useState<string | null>(null);
  const query = useQuery({
    queryKey: KEY,
    queryFn: async () => (await currentCaseFile()).move,
    refetchInterval: (state) => (state.state.data?.status === "running" ? 700 : false),
  });
  const current = query.data;
  const move =
    current?.kind === kind &&
    !current.after_a_stop &&
    (current.status === "running" || current.id === startedId)
      ? current
      : undefined;
  const runningId = move?.status === "running" ? move.id : undefined;
  useEffect(() => {
    if (runningId) setStartedId(runningId);
  }, [runningId]);
  const status = move?.status;
  useEffect(() => {
    if (status === "completed")
      announce(kind === "export" ? "사건 파일을 만들었습니다" : "사건을 가져왔습니다");
    if (status === "cancelled") announce("취소했습니다");
    if (status === "completed" && kind === "import") {
      for (const key of ["cases", "case", "runs"]) void queryClient.invalidateQueries({ queryKey: [key] });
    }
  }, [status, kind, queryClient]);
  const started = ({ move: next }: { move: CaseFileMove }) => {
    setStartedId(next.id ?? null);
    queryClient.setQueryData(KEY, next);
  };
  const again = () => setStartedId(null);
  // WHY: evidence: what a stopped program left behind holds files of the evidence, so the examiner reads what became of it.
  const stopped = current?.after_a_stop && current.status === "failed" ? current.error : undefined;
  return { move, busy: current?.status === "running", started, again, stopped };
}

function MoveProgress({ move }: { move: CaseFileMove }) {
  const total = move.total_bytes ?? 0;
  const done = Math.min(move.done_bytes ?? 0, total);
  return (
    <div className="case-field" data-testid="case-file-progress">
      <span>
        {move.phase}
        {total > 1 ? ` ${Math.floor((100 * done) / total)}%${timeLeft(move.remaining_seconds)}` : ""}
      </span>
      <progress
        aria-label="진행률"
        max={total || 1}
        value={total ? done : undefined}
        style={{ width: "100%" }}
      />
      <p className="case-help">창을 닫아도 계속됩니다. 끝나기 전에는 프로그램을 끄지 마세요.</p>
    </div>
  );
}

function LeftOut({ label, items, count }: { label: string; items: CaseFileLeftOut[]; count: number }) {
  if (!count) return null;
  return (
    <details>
      <summary>
        {label} {count.toLocaleString()}개
      </summary>
      <ul>
        {items.slice(0, 50).map((item) => (
          <li key={item.name} className="break-all">
            {item.name}: {item.reason}
          </li>
        ))}
      </ul>
    </details>
  );
}

function StoppedBefore({ error }: { error?: string }) {
  return error ? (
    <p className="case-output-check" data-level="warn" data-testid="case-file-stopped">
      {error}
    </p>
  ) : null;
}

function PathInput({
  label,
  value,
  onChange,
  folders = false,
  onFolder,
  children,
}: {
  label: string;
  value: string;
  onChange: (path: string) => void;
  folders?: boolean;
  onFolder?: (path: string) => void;
  children?: ReactNode;
}) {
  const id = useId();
  const [browsing, setBrowsing] = useState(false);
  return (
    <div className="case-field">
      <label htmlFor={id}>{label}</label>
      <div className="case-actions" style={{ justifyContent: "stretch" }}>
        <input
          id={id}
          type="text"
          style={{ flex: 1, minWidth: 0 }}
          value={value}
          onChange={(event) => onChange(typedPath(event.target.value))}
        />
        <button
          type="button"
          className="button"
          aria-expanded={browsing}
          onClick={() => setBrowsing((on) => !on)}
        >
          찾아보기
        </button>
      </div>
      {children}
      {browsing && (
        <BrowsePanel
          directoriesOnly={folders}
          filesOnly={!folders}
          onPick={(path) => {
            (onFolder ?? onChange)(path);
            setBrowsing(false);
          }}
        />
      )}
    </div>
  );
}

const joined = (folder: string, name: string) =>
  `${folder.replace(/[\\/]+$/, "")}${folder.includes("\\") || /^[A-Za-z]:/.test(folder) ? "\\" : "/"}${name}`;

export function ExportCaseDialog({ caseId, onClose }: { caseId: string; onClose: () => void }) {
  const { move, busy, started, again, stopped } = useMove("export");
  const [typed, setPath] = useState<string | null>(null);
  const [extracted, setExtracted] = useState(true);
  const [images, setImages] = useState(false);
  const plan = useQuery({
    queryKey: ["case-file-plan", caseId, extracted, images],
    queryFn: () => planCaseFile(caseId, extracted, images),
    retry: false,
    gcTime: 0,
  });
  const path = typed ?? plan.data?.suggested_path ?? "";
  const start = useMutation({
    mutationFn: () => exportCaseFile(caseId, { path, extracted, images }),
    onSuccess: started,
  });
  const cancel = useMutation({ mutationFn: cancelCaseFile });
  const running = move?.status === "running";
  const done = move?.status === "completed" ? move.result : undefined;
  const reason = busy
    ? "다른 사건 파일을 다루는 중입니다"
    : plan.isPending
      ? "크기를 재는 중입니다"
      : plan.error
        ? messageOf(plan.error)
        : !path.trim()
          ? "저장할 파일을 정하세요"
          : undefined;
  const notes = done?.notes ?? [];
  return (
    <Modal
      title="사건 내보내기"
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            닫기
          </button>
          {running ? (
            <button
              type="button"
              className="button roomy"
              onClick={() => cancel.mutate()}
              disabled={cancel.isPending}
            >
              내보내기 취소
            </button>
          ) : done ? null : (
            <ReasonButton className="button primary roomy" reason={reason} onClick={() => start.mutate()}>
              내보내기
            </ReasonButton>
          )}
        </>
      }
    >
      {running && move ? (
        <MoveProgress move={move} />
      ) : done ? (
        <div className="case-form" data-testid="case-file-done">
          <p>사건 파일을 만들었습니다.</p>
          <dl className="detail-grid">
            <dt>파일</dt>
            <dd className="mono break-all">{done.path}</dd>
            <dt>크기</dt>
            <dd>{formatBytes(done.size)}</dd>
            <dt>SHA-256</dt>
            <dd className="mono break-all">{done.sha256}</dd>
          </dl>
          {done.pictures_left_out || done.attachments_left_out ? (
            <p>
              기록에서 작은 그림 {(done.pictures_left_out ?? 0).toLocaleString()}개와 첨부의 첫 부분{" "}
              {(done.attachments_left_out ?? 0).toLocaleString()}개를 뺐습니다. 이 PC의 사건은 그대로입니다.
            </p>
          ) : null}
          {notes.map((note) => (
            <p key={note} className="case-output-check" data-level="warn">
              {note}
            </p>
          ))}
          <p className="case-help">{HASH_NOTE}</p>
        </div>
      ) : (
        <div className="case-form">
          <p className="case-output-check" data-level="warn" data-testid="case-file-private">
            이 파일에는 증거에서 나온 개인정보와 이 PC의 폴더 경로, 사용자 이름이 그대로 들어 있고 암호가 걸려
            있지 않습니다. 암호화된 USB에 담아 옮기세요.
          </p>
          <StoppedBefore error={stopped} />
          <PathInput
            label="저장할 파일"
            value={path}
            onChange={setPath}
            folders
            onFolder={(folder) => setPath(joined(folder, path.split(/[\\/]/).pop() || "사건.rapidcase"))}
          />
          <fieldset className="case-field">
            <legend>담을 것</legend>
            <p className="case-help">사건 정보, 증거 목록, 메모, 처리 결과, 판정은 늘 담습니다.</p>
            <label className="case-check">
              <input
                type="checkbox"
                checked={extracted}
                onChange={(event) => setExtracted(event.target.checked)}
              />{" "}
              증거에서 꺼낸 파일
            </label>
            <p className="case-help">
              이미지에서 꺼낸 파일, 추출하거나 복구한 파일, 사진의 작은 그림입니다.
              {plan.data?.extracted_count
                ? ` ${plan.data.extracted_count.toLocaleString()}개, ${formatBytes(plan.data.extracted_bytes)}`
                : ""}
            </p>
            {!extracted && (
              <p className="case-output-check" data-level="warn">
                빼면 받는 PC에서 원본 보기와 미리보기가 열리지 않습니다. 목록과 검색은 됩니다. 파일 내용을
                보려면 그 PC에서 원본 이미지로 다시 처리해야 합니다. 기록 안에 든 사진의 작은 그림과 메일
                첨부의 첫 부분, 전에 내보낸 목록도 뺍니다. 문서와 메일에서 읽은 글, 이미 만든 보고서에 넣은
                사진은 결과라서 그대로 담깁니다.
              </p>
            )}
            <label className="case-check">
              <input type="checkbox" checked={images} onChange={(event) => setImages(event.target.checked)} />{" "}
              원본 이미지 (E01, raw)
            </label>
          </fieldset>
          {plan.data ? (
            <div>
              <p>
                처리 작업 {plan.data.runs}개, 파일 {plan.data.file_count.toLocaleString()}개, 최대{" "}
                {formatBytes(plan.data.size_bytes)}
              </p>
              {plan.data.folder_evidence > 0 && (
                <p className="case-help">
                  이미지가 아닌 증거(폴더, 추출 파일) {plan.data.folder_evidence}개의 원본은 담지 않습니다.
                  따로 옮기세요.
                </p>
              )}
              {plan.data.folder_report_items > 0 && (
                <p className="case-output-check" data-level="warn">
                  이미지가 아닌 증거에서 보고서에 넣기로 표시한 항목이 {plan.data.folder_report_items}개
                  있습니다. 받는 PC에서는 이 항목이 든 보고서를 만들 수 없으니, 보고서는 이 PC에서 먼저
                  만드세요.
                </p>
              )}
              {plan.data.image_report_items > 0 && (
                <p className="case-output-check" data-level="warn">
                  보고서에 넣기로 표시한 항목이 {plan.data.image_report_items}개 있습니다. 꺼낸 파일을 빼면
                  받는 PC에서는 이 항목이 든 보고서를 만들 수 없으니, 보고서는 이 PC에서 먼저 만드세요.
                </p>
              )}
              <LeftOut label="담지 않는 것" items={plan.data.left_out} count={plan.data.left_out_count} />
            </div>
          ) : null}
          {plan.error ? <ErrorText>{messageOf(plan.error)}</ErrorText> : null}
          {start.error ? <ErrorText>{messageOf(start.error)}</ErrorText> : null}
          {move?.status === "failed" ? <ErrorText>{move.error}</ErrorText> : null}
          {move?.status === "cancelled" ? (
            <p>
              취소했습니다. 만들던 파일은 지웠습니다.{" "}
              <button type="button" className="button" onClick={again}>
                확인
              </button>
            </p>
          ) : null}
        </div>
      )}
    </Modal>
  );
}

export function ImportCaseFileDialog({ onClose }: { onClose: () => void }) {
  const { move, busy, started, stopped } = useMove("import");
  const hashId = useId();
  const [path, setPath] = useState("");
  const [typedFolder, setFolder] = useState<string | null>(null);
  const [expected, setExpected] = useState("");
  const wanted = path.trim();
  const inspected = useQuery({
    queryKey: ["case-file-inspect", wanted],
    queryFn: () => inspectCaseFile(wanted),
    enabled: wanted.toLowerCase().endsWith(".rapidcase"),
    retry: false,
    gcTime: 0,
  });
  const found = inspected.data;
  const folder = typedFolder ?? found?.folder ?? "";
  const start = useMutation({
    mutationFn: () => importCaseFile({ path: wanted, folder, expected_sha256: expected.replace(/\s/g, "") }),
    onSuccess: started,
  });
  const cancel = useMutation({ mutationFn: cancelCaseFile });
  const running = move?.status === "running";
  const done = move?.status === "completed" ? move.result : undefined;
  const runId = done?.run_ids?.[0];
  const badHash = expected.trim() !== "" && !/^[0-9a-f]{64}$/i.test(expected.replace(/\s/g, ""));
  const reason = busy
    ? "다른 사건 파일을 다루는 중입니다"
    : !wanted
      ? "사건 파일을 고르세요"
      : !found
        ? inspected.isFetching
          ? "파일을 읽는 중입니다"
          : "사건 파일(.rapidcase)을 고르세요"
        : badHash
          ? "SHA-256은 0-9, a-f로 된 64자리입니다"
          : undefined;
  return (
    <Modal
      title="사건 파일 가져오기"
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            닫기
          </button>
          {running ? (
            <button
              type="button"
              className="button roomy"
              onClick={() => cancel.mutate()}
              disabled={cancel.isPending}
            >
              가져오기 취소
            </button>
          ) : done?.case_id ? (
            !runId ? null : (
              <button
                type="button"
                className="button primary roomy"
                onClick={() => {
                  navigate({ runId, collection: "intake" });
                  onClose();
                }}
              >
                사건 열기
              </button>
            )
          ) : (
            <ReasonButton className="button primary roomy" reason={reason} onClick={() => start.mutate()}>
              가져오기
            </ReasonButton>
          )}
        </>
      }
    >
      {running && move ? (
        <MoveProgress move={move} />
      ) : done ? (
        <div className="case-form" data-testid="case-file-done">
          <p>
            사건 <strong>{done.case_number}</strong>을 가져왔습니다. 모든 파일의 SHA-256이 사건 파일의 목록과
            같습니다.
          </p>
          <dl className="detail-grid">
            <dt>SHA-256</dt>
            <dd className="mono break-all">{done.sha256}</dd>
          </dl>
          {!runId && (
            <p className="case-help">처리 작업이 없는 사건입니다. 첫 화면의 케이스 열기 목록에서 보세요.</p>
          )}
          {(done.notes ?? []).map((note) => (
            <p key={note} className="case-output-check" data-level="warn">
              {note}
            </p>
          ))}
          <p className="case-help">{HASH_NOTE}</p>
        </div>
      ) : (
        <div className="case-form">
          <StoppedBefore error={stopped} />
          <PathInput label="사건 파일 (.rapidcase)" value={path} onChange={setPath} />
          {inspected.error ? <ErrorText>{messageOf(inspected.error)}</ErrorText> : null}
          {found && (
            <>
              <dl className="detail-grid" data-testid="case-file-contents">
                <dt>사건</dt>
                <dd className="break-all">
                  {found.case_number} {found.name}
                </dd>
                <dt>만든 사람</dt>
                <dd className="break-all">{found.actor || "적혀 있지 않음"}</dd>
                <dt>들어 있는 것</dt>
                <dd>
                  증거 {found.evidence}개, 처리 작업 {found.runs}개
                  {found.images ? `, 원본 이미지 ${found.images}개` : ""}, 푼 크기{" "}
                  {formatBytes(found.size_bytes)}
                </dd>
              </dl>
              {found.size_bytes > SWELLS_FROM && found.size_bytes > found.file_bytes * SWELLS && (
                <p className="case-output-check" data-level="warn">
                  {formatBytes(found.file_bytes)}짜리 파일이 풀면 {formatBytes(found.size_bytes)}가 됩니다.
                  드라이브를 채우려고 만든 파일일 수 있으니, 보낸 사람에게 크기를 확인한 뒤 가져오세요.
                </p>
              )}
              <LeftOut label="보낸 PC에서 담지 않은 것" items={found.left_out} count={found.left_out_count} />
              {!found.extracted_files && (
                <p className="case-output-check" data-level="warn">
                  보낸 사람이 증거에서 꺼낸 파일
                  {found.copies_left_out.files
                    ? ` ${found.copies_left_out.files.toLocaleString()}개(${formatBytes(found.copies_left_out.size)})`
                    : ""}
                  를 뺐습니다. 추출하거나 복구한 파일도 없어 원본 보기, 미리보기, 추출한 파일 받기가 되지
                  않습니다. 기록에서도 작은 그림 {found.copies_left_out.pictures.toLocaleString()}개와 첨부의
                  첫 부분 {found.copies_left_out.attachments.toLocaleString()}개를 뺐습니다. 파일 내용을
                  보려면 원본 이미지로 다시 처리하세요.
                </p>
              )}
              {found.same_number && (
                <p className="case-help">
                  사건 번호가 같은 사건이 이미 있어 "(가져옴)"을 붙여 따로 더합니다.
                </p>
              )}
              <PathInput label="저장할 폴더" value={folder} onChange={setFolder} folders />
              <div className="case-field">
                <label htmlFor={hashId}>보낸 사람이 알려 준 SHA-256 (선택)</label>
                <input
                  id={hashId}
                  type="text"
                  className="mono"
                  autoComplete="off"
                  spellCheck={false}
                  value={expected}
                  onChange={(event) => setExpected(event.target.value)}
                />
                <p className="case-help">적으면 파일의 값과 견주고, 다르면 가져오지 않습니다. {HASH_NOTE}</p>
              </div>
              <p className="case-help">
                아는 사람에게서 받은 파일만 가져오세요.
                {found.images < found.evidence
                  ? " 담기지 않은 원본 증거의 위치는 가져온 뒤 직접 지정합니다."
                  : ""}
              </p>
            </>
          )}
          {start.error ? <ErrorText>{messageOf(start.error)}</ErrorText> : null}
          {move?.status === "failed" ? <ErrorText>{move.error} 사건은 더해지지 않았습니다.</ErrorText> : null}
          {move?.status === "cancelled" ? <p>취소했습니다. 풀던 폴더는 지웠습니다.</p> : null}
        </div>
      )}
    </Modal>
  );
}

export function PlaceEvidenceDialog({
  caseId,
  citationId,
  onClose,
  onNotice,
}: {
  caseId: string;
  citationId: string;
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const [path, setPath] = useState("");
  const [folders, setFolders] = useState(false);
  const save = useMutation({
    mutationFn: (confirmed: boolean) => placeEvidence(caseId, citationId, path.trim(), confirmed),
    onSuccess: (saved) => {
      for (const key of ["cases", "case"]) void queryClient.invalidateQueries({ queryKey: [key] });
      onNotice?.(`증거 ${saved.evidence_number}의 위치를 지정했습니다.`);
      onClose();
    },
  });
  const otherSize = save.error instanceof ApiError && save.error.status === 409;
  return (
    <Modal
      title="증거 위치 지정"
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="button roomy" onClick={onClose}>
            취소
          </button>
          <ReasonButton
            className="button primary roomy"
            reason={path.trim() ? undefined : "증거의 위치를 고르세요"}
            onClick={() => save.mutate(otherSize)}
          >
            {otherSize ? "그래도 지정" : "지정"}
          </ReasonButton>
        </>
      }
    >
      <div className="case-form">
        <p className="case-help">
          가져온 사건에는 증거의 위치가 없습니다. 이 PC에 있는 같은 증거를 지정하면 새로 처리할 수 있습니다.
          잘못 골랐으면 다시 지정할 수 있고, 바꾼 기록은 감사 기록에 남습니다.
        </p>
        <label className="case-check">
          <input type="checkbox" checked={folders} onChange={(event) => setFolders(event.target.checked)} />{" "}
          폴더 증거
        </label>
        <PathInput
          key={String(folders)}
          label="증거 위치"
          value={path}
          onChange={(next) => {
            save.reset();
            setPath(next);
          }}
          folders={folders}
        />
        {save.error ? <ErrorText>{messageOf(save.error)}</ErrorText> : null}
      </div>
    </Modal>
  );
}
