/**
 * 접수 dashboard cards (plan §9 X1). Each card receives its query results and
 * a navigation callback; data shaping lives in ./model.ts.
 */

import { useMutation, useQueries, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useId, useState } from "react";
import { announce } from "../../a11y";
import {
  type CaseNotes,
  type EvidencePartition,
  type EvidenceSource,
  getKeywordHitCount,
  saveCaseNotes,
} from "../../api/dashboard";
import type { CanonicalCounts, RunWarning } from "../../api/runs";
import { ToneChip } from "../../components/ToneChip";
import { Icon } from "../../icons";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { formatCount } from "../grid/gridUtils";
import { stepNameLabel } from "../stages/stepLabels";
import { formatBytes, partitionLabel } from "../tree/model/evidence";
import { CardEmpty } from "./Card";
import { evidenceItemCount, type KeywordRow } from "./model";

// --- 케이스 요약 노트 ---------------------------------------------------------

export function CaseNotesCard({ runId, notes }: { runId: string; notes: CaseNotes | undefined }) {
  const { timezone } = useTimezone();
  const client = useQueryClient();
  const [draft, setDraft] = useState<{ examiner: string; summary: string } | null>(null);
  const { examiner, summary } = draft ?? notes ?? { examiner: "", summary: "" };
  const dirty = draft !== null;
  const examinerId = useId();
  const summaryId = useId();
  const noteStateId = useId();

  const save = useMutation<CaseNotes, Error>({
    mutationFn: () => saveCaseNotes(runId, { examiner, summary }),
    onSuccess: (saved) => {
      client.setQueryData(["case-notes", runId], saved);
      setDraft(null);
      announce("케이스 요약 노트를 저장했습니다");
    },
    onError: (error: unknown) =>
      announce(`노트 저장 실패: ${error instanceof Error ? error.message : String(error)}`, {
        politeness: "assertive",
      }),
  });

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!save.isPending) save.mutate();
  };

  return (
    <form className="dash-notes" onSubmit={onSubmit} aria-busy={save.isPending}>
      <label htmlFor={examinerId}>분석관</label>
      <input
        id={examinerId}
        className="dash-input"
        value={examiner}
        maxLength={200}
        placeholder="예: 홍길동 (디지털포렌식팀)"
        onChange={(event) => setDraft({ examiner: event.target.value, summary })}
      />
      <label htmlFor={summaryId}>케이스 요약</label>
      <textarea
        id={summaryId}
        className="dash-input"
        rows={4}
        maxLength={20000}
        value={summary}
        placeholder="사건 개요, 분석 목적, 주의할 점을 적어 두면 보고서의 분석 범위에 들어갑니다."
        onChange={(event) => setDraft({ examiner, summary: event.target.value })}
      />
      <div className="dash-notes-foot">
        <button
          type="submit"
          className="button"
          aria-disabled={save.isPending || !dirty || undefined}
          aria-describedby={save.isPending || !dirty ? noteStateId : undefined}
        >
          {save.isPending ? "저장 중…" : "저장"}
        </button>
        {/* Saves/failures are announced through the shell live region (announce()). */}
        <span className="dash-note" id={noteStateId}>
          {dirty
            ? "저장하지 않은 변경이 있습니다"
            : notes?.updated_at
              ? `저장됨 · ${formatTimestamp(notes.updated_at, timezone)}`
              : "아직 저장된 노트가 없습니다"}
        </span>
      </div>
      {save.isError ? (
        <p className="error-text">
          저장하지 못했습니다: {save.error instanceof Error ? save.error.message : String(save.error)}
        </p>
      ) : null}
      <p className="dash-note">보고서의 분석관과 분석 범위가 비어 있으면 여기 적은 값으로 채웁니다.</p>
    </form>
  );
}

// --- 증거 소스 ---------------------------------------------------------------

export function EvidenceCard({
  source,
  counts,
  onOpenFiles,
  onProcess,
}: {
  source: EvidenceSource;
  onProcess: (partition: EvidencePartition) => void;
  counts: CanonicalCounts | undefined;
  onOpenFiles: () => void;
}) {
  const items = evidenceItemCount(counts);
  const selected = source.partitions.find((partition) => partition.selected);
  return (
    <div className="dash-evidence">
      <dl className="detail-grid">
        <dt>유형</dt>
        <dd>{source.kind === "image" ? "디스크 이미지" : source.kind === "file" ? "파일" : "폴더"}</dd>
        <dt>크기</dt>
        <dd>{formatBytes(source.size_bytes)}</dd>
        <dt>위치</dt>
        <dd className="mono break-all">{source.path || "—"}</dd>
        <dt>항목 수</dt>
        <dd>
          {items !== undefined
            ? `${formatCount(items)} (파일 후보 ${formatCount(counts?.files ?? 0)} + 아티팩트 ${formatCount(counts?.artifacts ?? 0)})`
            : "끝까지 처리된 작업에서만 셉니다"}
        </dd>
        <dt>선택 파티션</dt>
        <dd>{selected ? partitionLabel(selected) : source.partitions.length ? "선택 기록 없음" : "—"}</dd>
      </dl>
      {source.partitions.length ? (
        <table className="data-table" aria-label="파티션">
          <thead>
            <tr>
              <th scope="col">번호</th>
              <th scope="col">파일 시스템</th>
              <th scope="col">크기</th>
              <th scope="col">복구 대상</th>
            </tr>
          </thead>
          <tbody>
            {source.partitions.map((partition) => (
              <tr key={partition.number} className={partition.selected ? "selected" : undefined}>
                <td>{partition.number}</td>
                <td title={partition.description}>
                  {partition.filesystem === "unknown" ? "알 수 없음" : partition.filesystem.toUpperCase()}
                </td>
                <td>{formatBytes(partition.size_bytes)}</td>
                <td>
                  {partition.selected ? (
                    <button type="button" className="button ghost" onClick={onOpenFiles}>
                      선택됨 · 파일 보기
                    </button>
                  ) : partition.readable && partition.start_sector !== null ? (
                    <button
                      type="button"
                      className="button ghost"
                      aria-label={`파티션 ${partition.number} 처리`}
                      onClick={() => onProcess(partition)}
                    >
                      이 파티션 처리
                    </button>
                  ) : (
                    <span className="dash-note">{partition.recommended ? "권장" : "—"}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="dash-note">
          {source.kind === "image"
            ? "이미지 단계가 파티션 표를 기록하지 않았습니다."
            : "폴더·파일 증거에는 파티션이 없습니다."}
        </p>
      )}
      {source.partition_gap_lines.length ? (
        // WHY: unpartitioned sectors can hold evidence bytes a partition-only view never reads.
        <ul className="dash-note dash-partition-gaps" aria-label="파티션 밖 영역">
          {source.partition_gap_lines.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

// --- 키워드 일치 ---------------------------------------------------------------

/** Per-keyword match counts are fetched one after another (bounded `limit`) once the card is open. */
export const KEYWORD_COUNT_LIMIT = 100;

export function KeywordCard({
  runId,
  rows,
  enabled,
  onOpen,
}: {
  runId: string;
  rows: KeywordRow[];
  enabled: boolean;
  onOpen: (row: KeywordRow) => void;
}) {
  const results = useQueries({
    queries: rows.map((row) => ({
      queryKey: ["keyword-hits", runId, row.counted, KEYWORD_COUNT_LIMIT],
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        getKeywordHitCount(runId, row.counted, KEYWORD_COUNT_LIMIT, signal),
      enabled: false as boolean,
      retry: false,
      staleTime: 5 * 60_000,
    })),
  });
  // Sequential: row i starts once row i-1 has settled (avoids N parallel scans).
  const next = results.findIndex((result) => result.fetchStatus === "idle" && result.status === "pending");
  const anyFetching = results.some((result) => result.fetchStatus === "fetching");
  useEffect(() => {
    if (!enabled || anyFetching || next < 0) return;
    void results[next]?.refetch();
  }, [enabled, anyFetching, next, results]);

  if (rows.length === 0) {
    return (
      <CardEmpty title="키워드가 없습니다">
        처리할 때 찾은 키워드가 없고 저장한 검색도 없습니다. 검색 노드에서 검색한 뒤 저장하면 여기에 건수가
        표시됩니다.
      </CardEmpty>
    );
  }
  return (
    <table className="data-table" aria-label="키워드별 일치 건수">
      <thead>
        <tr>
          <th scope="col">키워드</th>
          <th scope="col">출처</th>
          <th scope="col" className="num">
            일치
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row, index) => {
          const result = results[index];
          const count = result?.data
            ? `${formatCount(Math.max(result.data.count, row.atLeast ?? 0))}${result.data.capped ? "+" : ""}`
            : result?.isError
              ? "오류"
              : enabled
                ? null
                : "—";
          return (
            <tr key={row.id}>
              <td>
                <button
                  type="button"
                  className="dash-link"
                  onClick={() => onOpen(row)}
                  aria-label={`${row.label} 검색 열기`}
                >
                  {row.label}
                </button>
              </td>
              <td className="dash-note">{row.source === "profile" ? "처리 설정" : "저장 검색"}</td>
              <td
                className="num"
                title={
                  result?.isError
                    ? String(result.error?.message ?? "")
                    : result?.data?.capped
                      ? "다 세지 못해 더 있을 수 있습니다. 키워드를 누르면 검색 화면에서 봅니다."
                      : undefined
                }
              >
                {count ?? (
                  <span className="dash-pending" title="불러오는 중">
                    <Icon name="spinner" className="dash-spin" />
                    <span className="visually-hidden">불러오는 중</span>
                  </span>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
