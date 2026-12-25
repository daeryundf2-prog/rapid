import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { resetArtifactCountsCache } from "../../api/collections";
import { importRun } from "../../api/runs";
import { resetEvidenceView } from "../../state/evidenceView";
import { navigate } from "../tree/adapter";
import { resetArtifactRecords } from "../viewer/artifactRecordCache";
import { resetPivotCounts } from "../viewer/pivotCounts";
import { forgetViewedRecords } from "../viewer/session";
import { resetSidNames } from "../viewer/sidNames";
import { BrowsePanel } from "./BrowsePanel";
import { ErrorText } from "./ErrorText";
import { Modal } from "./Modal";
import { ReasonButton } from "./ReasonButton";

export function ImportDialog({
  onClose,
  onNotice,
}: {
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const [outputDir, setOutputDir] = useState("");
  const [browsing, setBrowsing] = useState(false);

  const mutation = useMutation({
    mutationFn: () => importRun(outputDir.trim()),
    onSuccess: (job) => {
      // WHY: the summary can be identical even when a referenced JSONL artifact was replaced.
      resetArtifactCountsCache(job.run_id);
      resetArtifactRecords(job.run_id);
      resetPivotCounts(job.run_id);
      resetSidNames(job.run_id);
      resetEvidenceView(job.run_id);
      forgetViewedRecords(job.run_id);
      void queryClient.resetQueries({ queryKey: ["collection", job.run_id] });
      void queryClient.invalidateQueries({ queryKey: ["runs"] });
      onNotice?.("완료된 처리 작업을 불러왔습니다.");
      navigate({ runId: job.run_id, collection: "intake" });
      onClose();
    },
  });

  const reason = !outputDir.trim() ? "불러올 처리 작업 출력 폴더를 입력하세요." : undefined;

  return (
    <Modal title="불러오기" onClose={onClose} wide>
      <form
        className="case-modal-body"
        style={{ padding: 0 }}
        onSubmit={(event) => {
          event.preventDefault();
          if (!reason) mutation.mutate();
        }}
      >
        <div className="case-field">
          <label htmlFor="import-dir">완료된 처리 작업의 출력 폴더</label>
          <div className="case-actions" style={{ justifyContent: "stretch" }}>
            <input
              id="import-dir"
              type="text"
              style={{ flex: 1 }}
              value={outputDir}
              onChange={(e) => setOutputDir(e.target.value)}
            />
            <button type="button" className="button" onClick={() => setBrowsing((v) => !v)}>
              찾아보기
            </button>
          </div>
        </div>
        {browsing && (
          <BrowsePanel
            directoriesOnly
            initialPath={outputDir}
            onPick={(path) => {
              setOutputDir(path);
              setBrowsing(false);
            }}
          />
        )}
        {mutation.error && (
          <ErrorText>
            {mutation.error instanceof Error ? mutation.error.message : "불러오지 못했습니다."}
          </ErrorText>
        )}
        <div className="case-actions">
          <button type="button" className="button" onClick={onClose}>
            취소
          </button>
          <ReasonButton className="button primary" type="submit" reason={reason}>
            불러오기
          </ReasonButton>
        </div>
      </form>
    </Modal>
  );
}
