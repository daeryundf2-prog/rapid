/**
 * 보고 stage (console-ia §3).
 *
 * 보고 (design review F16): the page is a checklist first (what is in the report, what is 관련 있음
 * but left out, unverified evidence, unnamed decisions), then the items the report will carry,
 * then ONE primary export with the other formats under it (each says who it is for; a disabled
 * one says why in text). The run's output files fold into a closed section.
 */

import { useQuery } from "@tanstack/react-query";
import { useMemo, useRef, useState } from "react";
import { announce } from "../../a11y/announcer";
import { getCase } from "../../api/cases";
import { fetchOutputRows } from "../../api/collections";
import { CommandButton } from "../../commands/CommandButton";
import { useCommandState } from "../../commands/registry";
import { lazyFeature } from "../../components/lazyFeature";
import type { GridRow } from "../../contracts/collection";
import { serializeRoute } from "../../router";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatGridTime, formatTimestamp } from "../../utils/time";
import { useCaseLinks } from "../case/caseLink";
import { EXPORT_ACTIONS, reportCapNotice, useExportHistory } from "../case/exports";
import { ReasonButton } from "../case/ReasonButton";
import { REVIEW_LABELS, rowTimeZone } from "../grid/columns/common";
import { hasVerdict } from "../grid/columns/review";
import { formatCount } from "../grid/gridUtils";
import { applyReviewAction } from "../grid/reviewActions";
import {
  hashCheck,
  NOT_IN_REPORT_FILTER,
  reportChecklist,
  reviewerFilter,
  useReviewBoardRows,
} from "../review/boardModel";
import { FILE_TIME_QUALIFIER } from "../review/ReviewBoardCells";
import { errorText } from "../viewer/useAsync";
import { ErrorState } from "../views/ViewState";
import { useReviewCounts } from "./useReviewCounts";
import "./stages.css";

const DataGrid = lazyFeature(() => import("../grid/DataGrid").then((m) => m.DataGrid));

/** In-page sections of the 보고 page (the left panel jumps to them). */
const REPORT_SECTIONS = [
  { id: "report-check", label: "보고 전 점검" },
  { id: "report-preview", label: "보고서에 들어갈 항목" },
  { id: "report-export", label: "내보내기" },
  { id: "report-outputs", label: "처리 결과 파일" },
] as const;

/** Left panel of the 보고 stage: the page's sections (the export actions live in the page body). */
export function ReportPanel() {
  const { route } = useRoute();
  if (!route.runId) return <p className="pane-empty">케이스를 먼저 선택하세요.</p>;
  return (
    <nav className="stage-panel" aria-labelledby="report-sections-title" data-testid="report-panel">
      <h2 id="report-sections-title">보고 화면</h2>
      <ul>
        {REPORT_SECTIONS.map((section) => (
          <li key={section.id}>
            <button
              type="button"
              className="stage-link"
              onClick={() => {
                const target = document.getElementById(section.id);
                target?.scrollIntoView({ block: "start" });
                target?.focus({ preventScroll: true });
              }}
            >
              <span>{section.label}</span>
            </button>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** "2026-10-18 08:02:48 KST", with "파일 수정" for a file copy's mtime; "사건 시각 없음" when none. */
function eventTimeText(row: GridRow, tz: string): string {
  if (!row.timestamp) return "사건 시각 없음";
  const text = formatGridTime(row.timestamp, tz, rowTimeZone(row));
  return row.fields.timeKind === "file-mtime" ? `${text} (${FILE_TIME_QUALIFIER})` : text;
}

/** Preview rows shown at once; the export carries every included item. */
const PREVIEW_LIMIT = 200;

function ReportEvidenceHashCheck({ runId }: { runId: string }) {
  const caseId = useCaseLinks((s) => s.byRun[runId]?.caseId ?? null);
  const caseQuery = useQuery({
    queryKey: ["case", caseId],
    queryFn: () => getCase(caseId as string),
    enabled: Boolean(caseId),
    retry: false,
  });
  const hashes = caseQuery.data ? hashCheck(caseQuery.data.evidence) : null;
  return (
    <ul className="report-checklist" aria-label="증거 해시 점검">
      <li
        data-state={hashes ? (hashes.broken > 0 ? "bad" : hashes.unverified > 0 ? "todo" : "ok") : "unknown"}
      >
        <span className="report-check-label">해시 대조 안 된 증거</span>
        {hashes ? (
          <>
            <strong className="report-check-count">{formatCount(hashes.unverified + hashes.broken)}건</strong>
            <span className="report-check-help">
              {hashes.broken > 0 ? `불일치·실패 ${formatCount(hashes.broken)}건, ` : ""}
              증거 {formatCount(hashes.total)}건 중 대조 일치 {formatCount(hashes.matched)}건
            </span>
            {hashes.unverified + hashes.broken > 0 ? (
              <a className="report-check-link" href={serializeRoute({ runId, collection: "intake" })}>
                접수에서 확인
              </a>
            ) : null}
          </>
        ) : (
          <span className="report-check-help">
            {caseId
              ? caseQuery.isError
                ? "케이스 증거 정보를 읽지 못했습니다."
                : "확인 중…"
              : "케이스에 연결되지 않은 처리 작업이라 증거 해시 정보가 없습니다."}
          </span>
        )}
      </li>
    </ul>
  );
}

/** Centre of the 보고 stage. */
export function ReportPage() {
  const { route } = useRoute();
  const { timezone } = useTimezone();
  const runId = route.runId;
  const records = useExportHistory((s) => s.records);
  const counts = useReviewCounts(runId);
  const board = useReviewBoardRows(runId);
  const outputs = useQuery({
    queryKey: ["output-files", runId],
    queryFn: ({ signal }) => fetchOutputRows(runId as string, signal),
    enabled: Boolean(runId),
    retry: false,
    staleTime: 30_000,
  });
  const report = useCommandState("export.case-report");
  const openDialog = useCommandState("export.open");
  const [outputsOpen, setOutputsOpen] = useState(route.collection === "outputs" && Boolean(route.row));
  const [including, setIncluding] = useState(false);
  const [message, setMessage] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const checklistRef = useRef<HTMLElement>(null);
  const check = useMemo(
    () => (board.isSuccess ? reportChecklist(board.data) : null),
    [board.isSuccess, board.data],
  );
  const reloadingBoard = board.isPending || (board.isError && board.isFetching);
  if (!runId) return <p className="pane-empty">케이스를 먼저 선택하세요.</p>;
  const mine = records.filter((record) => record.runId === runId);
  const bookmarkIncluded = counts.data?.case_json.include_in_report ?? 0;
  const capNotice = reportCapNotice(counts.data?.report_candidates ?? check?.included.length);
  const outputCount = outputs.data?.rows.length;

  const retryBoard = async () => {
    const section = checklistRef.current;
    section?.focus();
    announce("판정 목록을 다시 불러오는 중입니다.");
    const result = await board.refetch();
    if (result.isSuccess && checklistRef.current === section) {
      announce("판정 목록을 다시 불러왔습니다.");
    }
  };

  const includeRelevant = async () => {
    if (including || !check?.relevantLeftOut.length) return;
    setIncluding(true);
    setMessage(null);
    try {
      const result = await applyReviewAction(runId, check.relevantLeftOut, "include-in-report");
      const text = `관련 있음 ${formatCount(result.applied)}건을 보고서에 포함했습니다.`;
      setMessage({ text, tone: "info" });
      announce(text);
    } catch (error) {
      const text = `보고서에 포함하지 못했습니다. ${error instanceof Error ? error.message : String(error)}`;
      setMessage({ text, tone: "error" });
      announce(text, { politeness: "assertive" });
    } finally {
      setIncluding(false);
    }
  };

  return (
    <section className="stage-page is-report" aria-labelledby="report-title" data-testid="report-page">
      <h2 id="report-title">보고</h2>

      <section
        key={runId}
        className="stage-section report-check"
        id="report-check"
        tabIndex={-1}
        aria-labelledby="report-check-title"
        ref={checklistRef}
      >
        <h3 id="report-check-title">보고 전 점검</h3>
        <ReportEvidenceHashCheck runId={runId} />
        {reloadingBoard ? (
          <p className="analysis-desc">판정 목록을 불러오는 중…</p>
        ) : !check ? (
          <ErrorState
            message={`판정 목록을 불러오지 못했습니다. ${errorText(board.error)}`}
            onRetry={() => void retryBoard()}
          />
        ) : (
          <ul className="report-checklist" data-testid="report-checklist">
            <li data-state={check.included.length + bookmarkIncluded > 0 ? "ok" : "todo"}>
              <span className="report-check-label">보고서 포함</span>
              <strong className="report-check-count">{formatCount(check.included.length)}건</strong>
              {check.included.length === 0 ? (
                <span className="report-check-help">
                  아직 없습니다. 검토 보드에서 행의 ⋯ 메뉴(행 메뉴) › ‘보고서 포함 표시’로 넣습니다.
                </span>
              ) : null}
              {bookmarkIncluded > 0 ? (
                <span className="report-check-help">
                  case.json 북마크 {formatCount(bookmarkIncluded)}건도 함께 나갑니다.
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
            <li data-state={check.unnamed > 0 ? "todo" : "ok"}>
              <span className="report-check-label">판정자 이름 없는 판정</span>
              <strong className="report-check-count">{formatCount(check.unnamed)}건</strong>
              {check.unnamed > 0 ? (
                <>
                  <span className="report-check-help">
                    {check.unnamedIncluded > 0
                      ? `보고서 포함 항목 중 ${formatCount(check.unnamedIncluded)}건. `
                      : ""}
                    누가 판정했는지 기록에 이름이 없습니다(보고서 본문에는 판정자가 들어가지 않습니다).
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
          <p className={`report-check-message${message.tone === "error" ? " is-error" : ""}`}>
            {message.text}
          </p>
        ) : null}
      </section>

      <section
        className="stage-section"
        id="report-preview"
        tabIndex={-1}
        aria-labelledby="report-preview-title"
      >
        <h3 id="report-preview-title">
          보고서에 들어갈 항목 {check ? `${formatCount(check.included.length)}건` : ""}
        </h3>
        {!check ? (
          <p className="analysis-desc">
            {reloadingBoard ? "판정 목록을 불러오는 중…" : "판정 목록을 다시 불러오면 미리보기를 표시합니다."}
          </p>
        ) : check.included.length === 0 ? (
          <p className="analysis-desc">보고서에 포함한 항목이 없습니다.</p>
        ) : (
          <>
            <table className="report-preview" aria-label="보고서에 들어갈 항목" data-testid="report-preview">
              <thead>
                <tr>
                  <th scope="col">판정</th>
                  <th scope="col">대상</th>
                  <th scope="col">사건 시각</th>
                  <th scope="col">메모</th>
                  <th scope="col">출처 경로</th>
                </tr>
              </thead>
              <tbody>
                {check.included.slice(0, PREVIEW_LIMIT).map((row) => (
                  <tr key={row.rowKey}>
                    <td data-label="판정">
                      {/* The stored verdict, as the report's 검토 상태 says it (every row here is 보고서 포함). */}
                      {row.reviewStatus && hasVerdict(row) ? REVIEW_LABELS[row.reviewStatus] : "판정 없음"}
                    </td>
                    <td data-label="대상" className="report-preview-target">
                      {row.title}
                    </td>
                    <td data-label="사건 시각">{eventTimeText(row, timezone)}</td>
                    <td data-label="메모">{String(row.fields.note ?? "") || "메모 없음"}</td>
                    <td data-label="출처 경로" className="report-preview-path">
                      {row.sourcePath ?? "경로 없음"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {check.included.length > PREVIEW_LIMIT ? (
              <p className="analysis-desc">
                처음 {formatCount(PREVIEW_LIMIT)}건만 보입니다.{" "}
                {capNotice
                  ? `${capNotice}.`
                  : `내보낸 파일에는 ${formatCount(check.included.length)}건이 모두 들어갑니다.`}
              </p>
            ) : null}
          </>
        )}
      </section>

      <section
        className="stage-section report-export"
        id="report-export"
        tabIndex={-1}
        aria-labelledby="report-export-title"
      >
        <h3 id="report-export-title">내보내기</h3>
        <div className="report-export-primary">
          <ReasonButton
            className="button primary roomy"
            reason={report.disabledReason}
            data-testid="report-export-primary"
            onClick={() => void openDialog.run()}
          >
            보고서 내보내기…
          </ReasonButton>
          <p className="report-export-audience">{EXPORT_ACTIONS[0]?.audience}</p>
        </div>
        <h4 className="report-export-more">다른 형식</h4>
        <ul className="report-export-list">
          {EXPORT_ACTIONS.filter((action) => action.kind !== "case-report").map((action) => (
            <li key={action.commandId}>
              <CommandButton command={action.commandId} label={`${action.label} 내보내기`} showReason />
              <p className="report-export-audience">{action.audience}</p>
            </li>
          ))}
        </ul>
        <h4 className="report-export-more">이 세션에서 내보낸 파일</h4>
        {mine.length === 0 ? (
          <p className="analysis-desc">아직 없습니다.</p>
        ) : (
          <table className="analysis-history" aria-label="내보내기 이력">
            <thead>
              <tr>
                <th scope="col">종류</th>
                <th scope="col">파일</th>
                <th scope="col">시각</th>
              </tr>
            </thead>
            <tbody>
              {mine.map((record) => (
                <tr key={`${record.at}:${record.fileName}`}>
                  <td>{record.label}</td>
                  <td className="mono">{record.fileName}</td>
                  <td>{formatTimestamp(record.at, timezone)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <details
        className="stage-section report-outputs"
        id="report-outputs"
        tabIndex={-1}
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
