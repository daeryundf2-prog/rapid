import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { deleteCase, listCases } from "../../api/cases";
import { currentReviewer } from "../review/author";
import { ErrorText } from "./ErrorText";
import { Modal } from "./Modal";

/** Remove one case from the list; the dialog names every file location that stays as it is. */
export function RemoveCaseDialog({
  caseId,
  onClose,
  onNotice,
}: {
  caseId: string;
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const cases = useQuery({ queryKey: ["cases"], queryFn: listCases, retry: false });
  const item = cases.data?.find((entry) => entry.case_id === caseId);
  const mutation = useMutation({
    mutationFn: () => deleteCase(caseId, currentReviewer()),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
      void queryClient.invalidateQueries({ queryKey: ["processing-snapshot"] });
      onNotice?.(`목록에서 케이스를 지웠습니다: ${item?.case_number ?? caseId}`);
      onClose();
    },
  });
  if (!item) {
    return (
      <Modal title="케이스 지우기" onClose={onClose}>
        {cases.isPending ? (
          <p aria-busy="true">케이스를 불러오는 중…</p>
        ) : (
          <ErrorText>케이스를 찾을 수 없습니다.</ErrorText>
        )}
      </Modal>
    );
  }
  const folders = item.evidence.flatMap((evidence) =>
    evidence.runs.flatMap((run) => (run.output_dir ? [run.output_dir] : [])),
  );
  return (
    <Modal title={`케이스 ${item.case_number} 지우기`} onClose={onClose} wide>
      <p>
        케이스 기록과 처리 작업 연결만 지웁니다. 처리 작업은 ‘케이스 없는 처리 작업’으로 남고, 남긴 판정과
        메모도 처리 작업에 그대로 있습니다.
      </p>
      <p>아래 파일과 폴더는 지우지 않습니다.</p>
      <dl className="case-kept" data-testid="case-kept">
        <dt>증거 {item.evidence.length}개</dt>
        {item.evidence.length ? (
          item.evidence.map((evidence) => (
            <dd key={evidence.citation_id} className="mono">
              {evidence.path}
            </dd>
          ))
        ) : (
          <dd>등록한 증거가 없습니다.</dd>
        )}
        <dt>처리 결과 폴더 {folders.length}개</dt>
        {folders.length ? (
          folders.map((folder) => (
            <dd key={folder} className="mono">
              {folder}
            </dd>
          ))
        ) : (
          <dd>연결된 처리 결과 폴더가 없습니다.</dd>
        )}
      </dl>
      <p className="case-reason">
        케이스 메모 {item.note_count}건과 지운 기록은 케이스 DB의 감사 기록에 남지만 화면에서는 다시 열 수
        없습니다.
      </p>
      {mutation.error && (
        <ErrorText>
          {mutation.error instanceof Error ? mutation.error.message : "지우지 못했습니다."}
        </ErrorText>
      )}
      <div className="case-actions">
        <button type="button" className="button" onClick={onClose}>
          취소
        </button>
        <button
          type="button"
          className="button danger"
          data-testid="case-remove-confirm"
          aria-disabled={mutation.isPending || undefined}
          onClick={() => {
            if (!mutation.isPending) mutation.mutate();
          }}
        >
          목록에서 지우기
        </button>
      </div>
    </Modal>
  );
}
