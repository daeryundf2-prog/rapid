/**
 * WHY: 보고 (design review F16): the page is a checklist first (what is in the report, what is 관련 있음
 * but left out, unverified evidence, unnamed decisions), then the items the report will carry,
 * then ONE primary export with the other formats under it (each says who it is for; a disabled
 * one says why in text). The run's output files fold into a closed section.
 */

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { fetchOutputRows } from "../../api/collections";
import { shownRunStatus } from "../../api/runs";
import { CommandButton } from "../../commands/CommandButton";
import { useCommandState } from "../../commands/registry";
import { statusLabel } from "../../components/Badge";
import { lazyFeature } from "../../components/lazyFeature";
import { problemCountText } from "../../components/RunFailure";
import { WaitPanel } from "../../components/WaitPanel";
import { serializeRoute } from "../../router";
import { useRoute, useRuns } from "../../state/hooks";
import { useRunCaseLink } from "../case/caseLink";
import { BUNDLE_LIMIT, OTHER_EXPORT_ACTIONS, REPORT_ACTION, reportCapNotice } from "../case/exports";
import { associationSentence, runSeal, useCaseDetail } from "../case/integrity";
import { ReasonButton } from "../case/ReasonButton";
import { formatCount } from "../grid/gridUtils";
import { NOT_IN_REPORT_FILTER, reviewerFilter } from "../review/boardModel";
import { errorText } from "../viewer/useAsync";
import { ErrorState } from "../views/ViewState";
import { EarlierDecisions } from "./EarlierDecisions";
import { BundleHash, ExportHistory } from "./ExportHistory";
import { ReportPreview } from "./ReportPreview";
import { STAGE_HEADING_ID } from "./stages";
import { useReportChecklist } from "./useReportChecklist";
import { useReviewCounts } from "./useReviewCounts";
import "./stages.css";

const DataGrid = lazyFeature(() => import("../grid/DataGrid").then((m) => m.DataGrid));

/** WHY: evidence: what a stopped run did not read is missing from the report, and no verdict list shows it. */
function ReportRunCheck({ runId }: { runId: string }) {
  const run = useRuns().runs.find((item) => item.run_id === runId);
  if (!run) return null;
  const status = shownRunStatus(run);
  const problems = problemCountText(run.problem_counts);
  return (
    <ul className="report-checklist" aria-label="처리 상태 점검">
      <li data-state={status === "completed" ? "ok" : "bad"} data-testid="report-check-run">
        <span className="report-check-label">처리 상태</span>
        <strong className="report-check-count">{statusLabel(status)}</strong>
        <span className="report-check-help">
          {status === "completed"
            ? (problems && `처리 문제 ${problems}`) || "처리 문제로 기록된 것이 없습니다."
            : "끝까지 처리하지 못한 결과입니다. 빠진 자료가 있을 수 있으니 ‘증거에 없다’고 적지 마세요."}
        </span>
        {status !== "completed" || problems ? (
          <a className="report-check-link" href={serializeRoute({ runId, collection: "process" })}>
            처리 문제 보기
          </a>
        ) : null}
      </li>
    </ul>
  );
}

function ReportEvidenceHashCheck({ runId }: { runId: string }) {
  /* WHY: the checklist must read the run's own seal (evidence the run processed), the same rule as
     the top-bar seal: a forced link or an unresolved citation never borrows another item's hash match. */
  const snapshot = useRunCaseLink(runId);
  const caseId = snapshot.data?.source === "case-db" ? snapshot.data.case_id : null;
  const caseQuery = useCaseDetail(caseId);
  const evidence = caseQuery.data?.evidence ?? null;
  const seal = evidence?.length ? runSeal(evidence, snapshot.data) : null;
  const total = seal ? seal.items.length + seal.unhashable.length : 0;
  const notMatched = seal ? total - seal.counts.matched : 0;
  const state = !seal
    ? "unknown"
    : seal.association !== "own"
      ? "todo"
      : seal.counts.broken > 0
        ? "bad"
        : notMatched > 0
          ? "todo"
          : "ok";
  const broken = seal?.counts.broken ? `불일치·실패 ${formatCount(seal.counts.broken)}건, ` : "";
  return (
    <ul className="report-checklist" aria-label="증거 해시 점검">
      <li data-state={state}>
        <span className="report-check-label">해시 대조 안 된 증거</span>
        {evidence && !evidence.length ? (
          <span className="report-check-help">케이스에 등록된 증거가 없어 대조할 해시가 없습니다.</span>
        ) : seal && seal.association !== "own" ? (
          <>
            <strong className="report-check-count">미검증</strong>
            <span className="report-check-help">{associationSentence(seal)}</span>
            <a className="report-check-link" href={serializeRoute({ runId, collection: "intake" })}>
              접수에서 확인
            </a>
          </>
        ) : seal ? (
          <>
            <strong className="report-check-count">{formatCount(notMatched)}건</strong>
            <span className="report-check-help">
              {`${broken}이 처리 작업의 증거 ${formatCount(total)}건 중 대조 일치 ${formatCount(seal.counts.matched)}건`}
            </span>
            {notMatched > 0 ? (
              <a className="report-check-link" href={serializeRoute({ runId, collection: "intake" })}>
                접수에서 확인
              </a>
            ) : null}
          </>
        ) : (
          <span className="report-check-help">
            {snapshot.isError
              ? "처리 작업의 케이스 연결 정보를 읽지 못했습니다."
              : snapshot.data && !caseId
                ? "케이스에 연결되지 않은 처리 작업이라 증거 해시 정보가 없습니다."
                : caseQuery.isError
                  ? "케이스 증거 정보를 읽지 못했습니다."
                  : "확인 중…"}
          </span>
        )}
      </li>
    </ul>
  );
}

export function ReportPage() {
  const { route } = useRoute();
  const runId = route.runId;
  const counts = useReviewCounts(runId);
  const { board, check, reloadingBoard, checklistRef, retryBoard, including, includeRelevant, message } =
    useReportChecklist(runId);
  const outputs = useQuery({
    queryKey: ["output-files", runId],
    queryFn: ({ signal }) => fetchOutputRows(runId as string, signal),
    enabled: Boolean(runId),
    retry: false,
    staleTime: 30_000,
  });
  const report = useCommandState(REPORT_ACTION.commandId);
  const [outputsOpen, setOutputsOpen] = useState(route.collection === "outputs" && Boolean(route.row));
  if (!runId) return <p className="pane-empty">케이스를 먼저 선택하세요.</p>;
  const bookmarkIncluded = counts.data?.case_json.include_in_report ?? 0;
  const capNotice = reportCapNotice(counts.data?.report_candidates ?? check?.included.length);
  const outputCount = outputs.data?.rows.length;

  return (
    <section className="stage-page is-report" aria-labelledby={STAGE_HEADING_ID} data-testid="report-page">
      <h1 id={STAGE_HEADING_ID} tabIndex={-1} className="stage-page-title">
        보고
      </h1>

      <section
        key={runId}
        className="stage-section report-check"
        id="report-check"
        tabIndex={-1}
        aria-labelledby="report-check-title"
        ref={checklistRef}
      >
        <h2 id="report-check-title">보고 전 점검</h2>
        <ReportRunCheck runId={runId} />
        <ReportEvidenceHashCheck runId={runId} />
        {reloadingBoard ? (
          <WaitPanel label="판정 목록을 불러오는 중…" />
        ) : !check ? (
          <ErrorState
            message={`판정 목록을 불러오지 못했습니다. ${errorText(board.error)}`}
            onRetry={() => void retryBoard()}
          />
        ) : (
          <ul className="report-checklist" data-testid="report-checklist">
            <li data-state={check.included.length > 0 ? "ok" : "todo"}>
              <span className="report-check-label">보고서 포함</span>
              <strong className="report-check-count">{formatCount(check.included.length)}건</strong>
              {check.included.length === 0 ? (
                <span className="report-check-help">
                  아직 없습니다. 검토 보드에서 행의 ⋯ 메뉴(행 메뉴) › ‘보고서 포함 표시’로 넣습니다.
                </span>
              ) : null}
              {bookmarkIncluded > 0 ? (
                <span className="report-check-help">
                  이 중 {formatCount(bookmarkIncluded)}건은 case.json 북마크입니다.
                </span>
              ) : null}
            </li>
            <li
              data-state={check.relevantLeftOut.length > 0 ? "todo" : "ok"}
              data-testid="report-check-left-out"
            >
              <span className="report-check-label">관련 있음 중 보고서 미포함</span>
              <strong className="report-check-count">{formatCount(check.relevantLeftOut.length)}건</strong>
              {check.relevantLeftOut.length > 0 ? (
                <span className="report-check-actions">
                  <button
                    type="button"
                    className="button"
                    disabled={including}
                    data-testid="report-include-relevant"
                    onClick={() => void includeRelevant()}
                  >
                    관련 있음 {formatCount(check.relevantLeftOut.length)}건 보고서에 포함
                  </button>
                  <a
                    className="report-check-link"
                    href={serializeRoute({
                      runId,
                      collection: "review",
                      status: "relevant",
                      cf: NOT_IN_REPORT_FILTER,
                    })}
                  >
                    검토 보드에서 하나씩 보기
                  </a>
                </span>
              ) : null}
            </li>
            <li data-state={check.unjudgedIncluded > 0 ? "todo" : "ok"} data-testid="report-check-unjudged">
              <span className="report-check-label">판정 없는 보고서 항목</span>
              <strong className="report-check-count">{formatCount(check.unjudgedIncluded)}건</strong>
              {check.unjudgedIncluded > 0 ? (
                <>
                  <span className="report-check-help">
                    보고서에 ‘판정 기록 없음’으로 적힙니다. 검토 보드에서 관련 여부를 정하세요.
                  </span>
                  <a className="report-check-link" href={serializeRoute({ runId, collection: "review" })}>
                    검토 보드에서 보기
                  </a>
                </>
              ) : null}
            </li>
            <li data-state={check.unnamed > 0 ? "todo" : "ok"}>
              <span className="report-check-label">검토자 이름 없는 판정</span>
              <strong className="report-check-count">{formatCount(check.unnamed)}건</strong>
              {check.unnamed > 0 ? (
                <>
                  <span className="report-check-help">
                    {check.unnamedIncluded > 0
                      ? `보고서 포함 항목 중 ${formatCount(check.unnamedIncluded)}건. `
                      : ""}
                    누가 판정했는지 기록에 이름이 없습니다. 보고서에도 이름 없이 나갑니다.
                  </span>
                  <a
                    className="report-check-link"
                    href={serializeRoute({ runId, collection: "review", cf: reviewerFilter("이름 없음") })}
                  >
                    검토 보드에서 보기
                  </a>
                </>
              ) : null}
            </li>
          </ul>
        )}
        {message ? (
          <p className={`report-check-message${message.tone === "error" ? " error-text" : ""}`}>
            {message.text}
          </p>
        ) : null}
      </section>

      <EarlierDecisions key={`earlier-${runId}`} runId={runId} />

      <section
        className="stage-section"
        id="report-preview"
        tabIndex={-1}
        aria-labelledby="report-preview-title"
      >
        <h2 id="report-preview-title">
          보고서에 들어갈 항목 {check ? `${formatCount(check.included.length)}건` : ""}
        </h2>
        {!check ? (
          <p className="analysis-desc">
            {reloadingBoard ? "판정 목록을 불러오는 중…" : "판정 목록을 다시 불러오면 미리보기를 표시합니다."}
          </p>
        ) : check.included.length === 0 ? (
          <p className="analysis-desc">보고서에 포함한 항목이 없습니다.</p>
        ) : (
          <ReportPreview rows={check.included} capNotice={capNotice} />
        )}
      </section>

      <section
        className="stage-section report-export"
        id="report-export"
        tabIndex={-1}
        aria-labelledby="report-export-title"
      >
        <h2 id="report-export-title">내보내기</h2>
        <div className="report-export-primary">
          <ReasonButton
            className="button primary roomy"
            reason={report.disabledReason}
            data-testid="report-export-primary"
            onClick={() => void report.run()}
          >
            보고서 내보내기…
          </ReasonButton>
          <p className="report-export-note">
            {REPORT_ACTION.audience}용: {REPORT_ACTION.contents} ({REPORT_ACTION.file})
          </p>
        </div>
        <h3 className="report-export-more" id="report-formats-title">
          다른 형식
        </h3>
        <table className="data-table is-dense report-formats" aria-labelledby="report-formats-title">
          <thead>
            <tr>
              <th scope="col">형식</th>
              <th scope="col">들어 있는 것</th>
              <th scope="col">받는 사람</th>
              <th scope="col">파일</th>
              <th scope="col">
                <span className="visually-hidden">내보내기</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {OTHER_EXPORT_ACTIONS.map((action) => (
              <tr key={action.commandId}>
                <th scope="row">{action.label}</th>
                <td>{action.contents}</td>
                <td>{action.audience}</td>
                <td>{action.file}</td>
                <td>
                  <CommandButton
                    command={action.commandId}
                    label="내보내기"
                    accessibleName={`${action.label} 내보내기`}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="report-export-note">{BUNDLE_LIMIT}</p>
        <BundleHash runId={runId} />
        <h3 className="report-export-more">내보내기 이력</h3>
        <ExportHistory runId={runId} />
      </section>

      <details
        className="stage-section report-outputs"
        open={outputsOpen}
        onToggle={(event) => setOutputsOpen(event.currentTarget.open)}
      >
        <summary>처리 결과 파일{outputCount !== undefined ? ` (${formatCount(outputCount)})` : ""}</summary>
        <p className="analysis-desc">
          이 처리 작업이 만든 산출 파일(아티팩트 JSON·보고 원본 등)입니다. 보고서가 아닙니다.
        </p>
        {outputsOpen ? (
          <div className="stage-report-grid">
            <DataGrid />
          </div>
        ) : null}
      </details>
    </section>
  );
}
