/**
 * 접수 case cards (AXIOM adoption E1, plan §3.1): 사건 정보 (편집) · 증거 목록 (런 상태 · 런 추가) ·
 * 처리 설정 스냅샷 · 처리 문제 (사유별, 미리보기 ≤ 20, 전체 보기) · 케이스 메모 (작성자 · 시각 · 이력).
 * A run without a case keeps working: 사건 정보 offers "케이스에 연결", 증거/메모 explain why they
 * are empty, the snapshot reads the run request and the problems card reads the run summary.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, Fragment, useId, useState } from "react";
import { announce } from "../../a11y";
import {
  addCaseNote,
  type CaseDetail,
  type CaseNotes,
  deleteCaseNote,
  getRunProblems,
  koCompare,
  listCaseNotes,
  type ProcessingSnapshot,
  type RunProblems,
  type UnanalyzedSummary,
} from "../../api/cases";
import type { RunPlan } from "../../api/runPlan";
import { shownRunStatus } from "../../api/runs";
import { CommandButton } from "../../commands/CommandButton";
import { StatusBadge } from "../../components/Badge";
import { ToneChip } from "../../components/ToneChip";
import { serializeRoute } from "../../router";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { LEVEL_LABEL } from "../case/CaseDialogs";
import { useCaseDialogs } from "../case/dialogs";
import { EvidenceHashButton, ItemSealChip } from "../case/IntegritySeal";
import { caseQueryKey, useCaseDetail } from "../case/integrity";
import { ReasonButton } from "../case/ReasonButton";
import { summarizeRunRequest } from "../case/runSummary";
import { EVIDENCE_TYPE_LABEL } from "../case/wizardModel";
import { formatCount } from "../grid/gridUtils";
import { formatBytes } from "../tree/model/evidence";
import { CardEmpty } from "./Card";

export const PROBLEM_PREVIEW = 20;

const LEVEL_TONE: Record<string, "danger" | "warn" | "info"> = {
  error: "danger",
  warning: "warn",
  notice: "info",
};
export const caseNotesQueryKey = (caseId: string) => ["case-notes-db", caseId] as const;

/** Case-side queries of the dashboard (the snapshot query is shared with CaseFeature's link store). */
export function useCaseIntakeData(
  runId: string,
  snapshot: ProcessingSnapshot | undefined,
  runFinished: boolean,
  state: string,
) {
  const caseId = snapshot?.source === "case-db" ? snapshot.case_id : null;
  const detail = useCaseDetail(caseId);
  const notes = useQuery({
    queryKey: caseNotesQueryKey(caseId ?? ""),
    queryFn: () => listCaseNotes(caseId as string),
    enabled: Boolean(caseId),
    retry: false,
  });
  const problems = useQuery({
    queryKey: ["run-problems", runId, state],
    queryFn: () => getRunProblems(runId, { limit: PROBLEM_PREVIEW }),
    enabled: runFinished,
    retry: false,
  });
  const evidenceNumber = String(
    snapshot?.evidence?.evidence_number ?? snapshot?.snapshot.evidence?.evidence_number ?? "",
  );
  return { caseId, evidenceNumber, detail, notes, problems };
}

// --- 사건 정보 -------------------------------------------------------------------

export function NoCaseLink() {
  return (
    <div className="dash-empty" data-testid="no-case">
      <p className="dash-empty-title">케이스 없음</p>
      <p className="dash-empty-text">
        케이스 없이 실행한 처리 작업입니다. 케이스에 연결하면 증거 목록과 케이스 메모를 쓸 수 있고, 사건
        번호·증거 번호가 인용과 보고서에 붙습니다.
      </p>
      <CommandButton command="case.link" label="케이스에 연결" showReason />
    </div>
  );
}

export function CaseInfoCard({ detail }: { detail: CaseDetail }) {
  const { timezone } = useTimezone();
  const rows: Array<[string, string]> = [
    ["사건 번호", detail.case_number],
    ["사건명", detail.name],
    ["사건 유형", detail.case_type],
    ["분석관", detail.examiner],
    ["의뢰처", detail.requester],
    ["소속", detail.organization],
    ["사건 상태", detail.status === "closed" ? "종결" : "진행 중"],
    ["설명", detail.description],
    ["케이스 폴더", detail.case_root],
    ["인용 ID 접두", detail.citation_prefix === detail.case_number ? "" : detail.citation_prefix],
    ["만든 시각", formatTimestamp(detail.created_at, timezone)],
  ];
  return (
    <div className="dash-case-info" data-testid="case-info">
      {detail.received ? <span className="badge info">가져온 사건</span> : null}
      <dl className="detail-grid">
        {rows
          .filter(([, value]) => value)
          .map(([label, value]) => (
            <Fragment key={label}>
              <dt>{label}</dt>
              <dd
                className={label === "케이스 폴더" || label === "인용 ID 접두" ? "mono break-all" : undefined}
              >
                {value}
              </dd>
            </Fragment>
          ))}
      </dl>
      <div className="dash-row">
        <CommandButton command="case.edit" label="편집" showReason />
        <CommandButton command="case.export" label="내보내기" showReason />
      </div>
    </div>
  );
}

// --- 증거 목록 -------------------------------------------------------------------

export function CaseEvidenceCard({ detail, currentRunId }: { detail: CaseDetail; currentRunId: string }) {
  const openDialog = useCaseDialogs((s) => s.openDialog);
  const evidence = [...detail.evidence].sort((a, b) => koCompare(a.evidence_number, b.evidence_number));
  return (
    <div className="dash-case-evidence" data-testid="case-evidence">
      {evidence.length === 0 ? (
        <CardEmpty title="증거가 없습니다">
          증거를 추가하면 증거마다 처리 작업을 시작할 수 있습니다.
        </CardEmpty>
      ) : (
        <table className="data-table" aria-label="증거 목록">
          <thead>
            <tr>
              <th scope="col">번호</th>
              <th scope="col">증거</th>
              <th scope="col">해시</th>
              <th scope="col">처리 작업</th>
              <th scope="col">
                <span className="visually-hidden">동작</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {evidence.map((item) => (
              <tr key={item.citation_id}>
                <th scope="row">{item.evidence_number}</th>
                <td>
                  <span>{item.display_name}</span>{" "}
                  <span className="dash-note">
                    {EVIDENCE_TYPE_LABEL[item.source_type] ?? item.source_type}
                  </span>
                  <div className={item.path ? "dash-note mono break-all" : "dash-note"} title={item.path}>
                    {item.path || "위치 지정 안 됨"}
                    {item.size_bytes !== null ? ` (${formatBytes(item.size_bytes)})` : ""}
                  </div>
                </td>
                <td>
                  {item.path && !detail.received ? null : (
                    <button
                      type="button"
                      data-testid="evidence-place"
                      className="button"
                      onClick={() =>
                        openDialog("evidence-place", {
                          caseId: detail.case_id,
                          evidenceCitationId: item.citation_id,
                        })
                      }
                    >
                      {item.path ? "위치 바꾸기" : "위치 지정"}
                    </button>
                  )}
                  <ItemSealChip item={item} />
                  <EvidenceHashButton caseId={detail.case_id} item={item} />
                </td>
                <td>
                  {item.runs.length === 0 ? (
                    <span className="dash-note">처리 작업 없음</span>
                  ) : (
                    <ul className="dash-run-list" aria-label={`증거 ${item.evidence_number} 처리 작업`}>
                      {item.runs.map((run) => (
                        <li key={run.run_id}>
                          <a
                            className="dash-link"
                            href={serializeRoute({ runId: run.run_id, collection: "intake" })}
                            aria-current={run.run_id === currentRunId ? "page" : undefined}
                            aria-label={`증거 ${item.evidence_number} 처리 작업 ${run.run_id.slice(0, 8)} 열기`}
                          >
                            {run.run_id.slice(0, 8)}
                          </a>{" "}
                          {run.exists ? (
                            <StatusBadge status={shownRunStatus(run)} />
                          ) : (
                            <span className="dash-note">제거됨</span>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </td>
                <td>
                  {item.runnable === false ? (
                    <span className="dash-note" data-testid="evidence-register-only">
                      등록만
                    </span>
                  ) : null}
                  <ReasonButton
                    className="button ghost"
                    aria-label={`증거 ${item.evidence_number} 처리 작업 추가`}
                    reason={
                      item.runnable === false
                        ? item.run_blocked_reason || "바로 처리할 수 없는 증거입니다"
                        : undefined
                    }
                    onClick={() =>
                      openDialog("run-add", { caseId: detail.case_id, evidenceCitationId: item.citation_id })
                    }
                  >
                    처리 작업 추가
                  </ReasonButton>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="dash-row">
        <CommandButton command="case.evidence.add" label="증거 추가" showReason />
      </div>
    </div>
  );
}

// --- 처리 설정 스냅샷 ------------------------------------------------------------

const ORIGIN_NOTE: Record<string, string> = {
  "case-run": "처리 작업 시작 시 케이스에 고정된 처리 옵션입니다.",
  "linked-run": "케이스에 연결할 때 처리 작업 기록에서 옮긴 처리 옵션입니다.",
  "run-request": "케이스 없이 실행된 처리 작업: 처리 작업 요청 기준입니다 (케이스에 고정되지 않음).",
};

/** One-line reading of the snapshot (the full table folds under 설정 전체 보기). */
export function snapshotSummary(snapshot: ProcessingSnapshot, timezone: string): string {
  const body = snapshot.snapshot;
  const mode = summarizeRunRequest(body.request ?? null).find((row) => row.key === "mode")?.value;
  const parts = [
    mode ? `처리 모드 ${mode}` : "처리 모드 기록 없음",
    `수집 항목 ${formatCount(body.profile?.artifacts_kinds?.length ?? 0)}종`,
    `${body.request?.keywords ? "고른" : "기본"} 키워드 ${formatCount(body.profile?.keywords?.length ?? 0)}개`,
  ];
  return `${parts.join(", ")} (${formatTimestamp(snapshot.captured_at, timezone)}에 기록)`;
}

export function SnapshotCard({ snapshot, plan }: { snapshot: ProcessingSnapshot; plan?: RunPlan }) {
  const { timezone } = useTimezone();
  const body = snapshot.snapshot;
  const names = new Map(
    plan?.groups.flatMap((group) => [group, ...group.tasks]).map((item) => [item.id, item.label] as const),
  );
  const rows = summarizeRunRequest(body.request ?? null, names);
  const keywords = body.profile?.keywords ?? [];
  // The full table renders only while open: the folded card reads one line (and one copy of each
  // value, so the summary is the only "처리 모드" on screen).
  const [open, setOpen] = useState(false);
  return (
    <div className="dash-snapshot" data-testid="snapshot">
      <p className="dash-snapshot-summary">{snapshotSummary(snapshot, timezone)}</p>
      <p className="dash-note">{ORIGIN_NOTE[String(body.origin)] ?? ORIGIN_NOTE["run-request"]}</p>
      <details className="dash-details" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>설정 전체 보기 ({formatCount(rows.length)}항목)</summary>
        {open ? (
          <>
            <dl className="detail-grid">
              {body.evidence?.evidence_number ? (
                <>
                  <dt>증거</dt>
                  <dd>
                    {body.evidence.evidence_number}{" "}
                    <span className="mono break-all">{body.evidence.path}</span>
                  </dd>
                </>
              ) : body.request?.root ? (
                <>
                  <dt>증거 경로</dt>
                  <dd className="mono break-all">{String(body.request.root)}</dd>
                </>
              ) : null}
              {keywords.length && !body.request?.keywords ? (
                <>
                  <dt>기본 키워드</dt>
                  <dd>{[...keywords].sort(koCompare).join(", ")}</dd>
                </>
              ) : null}
              {body.file ? (
                <>
                  <dt>기록 파일</dt>
                  <dd className="mono break-all">{body.file}</dd>
                </>
              ) : null}
            </dl>
            <table className="data-table" aria-label="처리 설정">
              <tbody>
                {rows.map((row) => (
                  <tr key={row.key} data-key={row.key}>
                    <th scope="row">{row.label}</th>
                    <td className={row.key === "output_dir" ? "mono break-all" : undefined}>{row.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        ) : null}
      </details>
    </div>
  );
}

// --- 처리 문제 -------------------------------------------------------------------

export function ProblemsCard({ runId, problems }: { runId: string; problems: RunProblems }) {
  const openDialog = useCaseDialogs((s) => s.openDialog);
  if (problems.total === 0) {
    return <CardEmpty title="기록된 처리 문제(경고·파서 오류·실패 단계) 없음" />;
  }
  return (
    <ul className="dash-problems" aria-label="처리 문제 사유별" data-testid="problems">
      {problems.groups.map((group) => (
        <li key={group.reason_id} className="dash-problem">
          <details>
            <summary>
              <ToneChip tone={LEVEL_TONE[group.level] ?? ""}>
                {LEVEL_LABEL[group.level] ?? group.level}
              </ToneChip>{" "}
              <span className="dash-problem-label">{group.label_ko}</span>{" "}
              <span className="badge muted">{formatCount(group.count)}</span>
            </summary>
            <ul className="dash-issues" aria-label={`${group.label_ko} 미리보기`}>
              {group.items.map((item, index) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: problem items have no id; order is stable
                <li key={index}>
                  {item.step_label ? <strong>{item.step_label}</strong> : null} {item.message}
                </li>
              ))}
            </ul>
          </details>
          {group.more ? (
            <button
              type="button"
              className="button ghost"
              aria-label={`${group.label_ko} 전체 보기 (${formatCount(group.count)}건)`}
              onClick={() =>
                openDialog("problems", { runId, reasonId: group.reason_id, reasonLabel: group.label_ko })
              }
            >
              전체 보기
            </button>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

// WHY: mirrors the run_problems.py unanalyzed schema (reason_id, label_ko, count, missing_ko) as-is.
export function UnanalyzedCard({ unanalyzed }: { unanalyzed: UnanalyzedSummary }) {
  if (unanalyzed.total === 0) {
    return <CardEmpty title="읽지 못했다고 기록된 데이터 없음" />;
  }
  return (
    <ul className="dash-unanalyzed" aria-label="분석 못 한 데이터 사유별" data-testid="unanalyzed">
      {unanalyzed.groups.map((group) => (
        <li key={group.reason_id} className="dash-unanalyzed-row">
          <span className="dash-problem-label">{group.label_ko}</span>{" "}
          <span className="badge muted">{formatCount(group.count)}건</span>{" "}
          <span className="dash-note">
            {group.reason_id === "parser-partial" ? "이유" : "필요한 것"}: {group.missing_ko}
          </span>
          {group.detail_ko?.length ? (
            <ul className="dash-unanalyzed-detail" aria-label={`${group.label_ko} 세부`}>
              {group.detail_ko.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

// --- 케이스 메모 -----------------------------------------------------------------

export function CaseMemoCard({
  caseId,
  examiner,
  notes,
}: {
  caseId: string;
  examiner: string;
  notes: CaseNotes;
}) {
  const { timezone } = useTimezone();
  const client = useQueryClient();
  const textId = useId();
  const authorId = useId();
  const [text, setText] = useState("");
  const [author, setAuthor] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const authorValue = author ?? examiner;
  const refresh = () => {
    void client.invalidateQueries({ queryKey: caseNotesQueryKey(caseId) });
    void client.invalidateQueries({ queryKey: caseQueryKey(caseId) });
  };
  const add = useMutation({
    mutationFn: () => addCaseNote(caseId, { text: text.trim(), author: authorValue.trim() }),
    onSuccess: () => {
      setText("");
      refresh();
      announce("케이스 메모를 추가했습니다");
    },
    onError: (error: unknown) =>
      announce(`메모 추가 실패: ${error instanceof Error ? error.message : String(error)}`, {
        politeness: "assertive",
      }),
  });
  const remove = useMutation({
    mutationFn: (noteId: number) => deleteCaseNote(caseId, noteId, authorValue.trim()),
    onSuccess: () => {
      refresh();
      announce("메모를 삭제했습니다 (이력에 남음)");
    },
  });
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (text.trim() && !add.isPending) add.mutate();
  };
  const reason = !text.trim() ? "메모 내용을 입력하세요" : undefined;

  return (
    <div className="dash-memo" data-testid="case-memo">
      {notes.notes.length === 0 ? (
        <p className="dash-note">아직 메모가 없습니다.</p>
      ) : (
        <ul className="dash-memo-list" aria-label="케이스 메모">
          {notes.notes.map((note) => (
            <li key={note.id} className="dash-memo-item">
              <p className="dash-memo-meta">
                <strong>{note.author || "작성자 미지정"}</strong> ·{" "}
                <time dateTime={note.created_at}>{formatTimestamp(note.created_at, timezone)}</time>
              </p>
              <p className="dash-memo-text">{note.text}</p>
              <button
                type="button"
                className="button ghost"
                aria-label={`${note.author || "작성자 미지정"} 메모 삭제 (${formatTimestamp(note.created_at, timezone)})`}
                onClick={() => remove.mutate(note.id)}
              >
                삭제
              </button>
            </li>
          ))}
        </ul>
      )}
      <form className="dash-notes" onSubmit={onSubmit} aria-busy={add.isPending}>
        <label htmlFor={textId}>새 메모</label>
        <textarea
          id={textId}
          className="dash-input"
          rows={3}
          maxLength={10000}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
        <div className="dash-notes-foot">
          <label htmlFor={authorId}>작성자</label>
          <input
            id={authorId}
            className="dash-input"
            style={{ inlineSize: "auto", flex: 1 }}
            maxLength={200}
            value={authorValue}
            placeholder="분석관"
            onChange={(event) => setAuthor(event.target.value)}
          />
          <ReasonButton type="submit" className="button" reason={add.isPending ? "추가 중입니다" : reason}>
            {add.isPending ? "추가 중…" : "메모 추가"}
          </ReasonButton>
        </div>
      </form>
      {add.isError ? (
        <p className="error-text">
          추가하지 못했습니다: {add.error instanceof Error ? add.error.message : ""}
        </p>
      ) : null}
      <button
        type="button"
        className="button ghost"
        aria-expanded={showHistory}
        onClick={() => setShowHistory((value) => !value)}
      >
        이력{" "}
        {showHistory
          ? "접기"
          : `보기 (${formatCount(notes.history_count)}건 · 삭제 ${formatCount(notes.deleted_count)}건)`}
      </button>
      {showHistory && notes.history_count > notes.history.length ? (
        <p>
          최근 {formatCount(notes.history.length)}건만 보입니다 (전체 {formatCount(notes.history_count)}건)
        </p>
      ) : null}
      {showHistory ? (
        <ol className="dash-memo-history" aria-label="메모 이력">
          {notes.history.map((entry) => (
            <li key={entry.id}>
              <time dateTime={entry.at}>{formatTimestamp(entry.at, timezone)}</time> ·{" "}
              {entry.actor || "작성자 미지정"} · {entry.action === "deleted" ? "삭제" : "작성"} —{" "}
              <span className="dash-memo-text">{entry.text}</span>
            </li>
          ))}
        </ol>
      ) : null}
    </div>
  );
}
