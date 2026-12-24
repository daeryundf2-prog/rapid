import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { type CaseDetail, type CaseEvidence, koCompare, listCases } from "../../api/cases";
import { deleteRun, listRuns, type RunListItem } from "../../api/runs";
import { useRuns, useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { formatCount } from "../grid/gridUtils";
import { navigate } from "../tree/adapter";
import { useCaseDialogs } from "./dialogs";
import { ErrorText } from "./ErrorText";
import { Modal } from "./Modal";
import { ReasonButton } from "./ReasonButton";
import { runDeleteBlockedReason } from "./runDeleteRule";

export { runDeleteBlockedReason };

const STATUS_LABEL: Record<string, string> = {
  queued: "대기",
  running: "실행 중",
  completed: "완료",
  failed: "실패",
  cancelled: "취소됨",
  canceled: "취소됨",
  interrupted: "중단됨",
};

export function runLabel(run: RunListItem): string {
  const root = run.request?.root || run.request?.output_dir || "";
  const name = root
    .replace(/[/\\]+$/, "")
    .split(/[/\\]/)
    .pop();
  return name || run.run_id;
}

const FILTER_FROM = 10;

function lastActivity(run: RunListItem, timezone: string): string {
  const at = run.updated_at || run.created_at;
  return at ? formatTimestamp(at, timezone, { precision: "minute" }) : "";
}

const fold = (text: string) => text.normalize("NFC").toLowerCase();

function runMatches(needle: string, run: RunListItem, ...names: string[]): boolean {
  return fold([...names, runLabel(run), run.request?.root ?? "", run.run_id].join("\n")).includes(needle);
}

function RunRow({
  run,
  label,
  currentRunId,
  onClose,
}: {
  run: RunListItem;
  label: string;
  currentRunId: string | null;
  onClose: () => void;
}) {
  const confirmDelete = useCaseDialogs((s) => s.confirmDelete);
  const { timezone } = useTimezone();
  const when = lastActivity(run, timezone);
  const id = `처리 ID ${run.run_id.slice(0, 8)}`;
  return (
    <li className="case-actions case-tree-run" style={{ justifyContent: "space-between" }}>
      <button
        type="button"
        className="button"
        aria-current={run.run_id === currentRunId ? "true" : undefined}
        onClick={() => {
          navigate({ runId: run.run_id, collection: "intake" });
          onClose();
        }}
      >
        <span>
          {label} · {STATUS_LABEL[run.status] ?? run.status}
        </span>{" "}
        <span className="case-tree-run-meta">
          {[when && `마지막 활동 ${when}`, id].filter(Boolean).join(" · ")}
        </span>
      </button>
      <ReasonButton
        aria-label={`${label} (${id}) 삭제`}
        reason={runDeleteBlockedReason(run.status)}
        onClick={() => confirmDelete(run.run_id)}
      >
        삭제
      </ReasonButton>
    </li>
  );
}

/**
 * Case switcher (AXIOM adoption E1): 케이스 › 증거 › 런, then the runs started without a case
 * ("케이스 없는 런", still openable and deletable). Cases and evidence in Korean natural order.
 */
export function CasePicker({ currentRunId, onClose }: { currentRunId: string | null; onClose: () => void }) {
  const runs = useQuery({ queryKey: ["runs", "picker"], queryFn: listRuns, retry: false });
  const cases = useQuery({ queryKey: ["cases"], queryFn: listCases, retry: false });
  const [filter, setFilter] = useState("");
  const needle = fold(filter.trim());
  const byId = new Map((runs.data ?? []).map((run) => [run.run_id, run]));
  const linked = new Set<string>();
  for (const item of cases.data ?? []) {
    for (const evidence of item.evidence) for (const run of evidence.runs) linked.add(run.run_id);
  }
  const runOf = (brief: CaseEvidence["runs"][number]): RunListItem | undefined =>
    byId.get(brief.run_id) ??
    (runs.data || brief.exists === false
      ? undefined
      : {
          run_id: brief.run_id,
          status: brief.status,
          created_at: brief.completed_at ?? brief.created_at ?? undefined,
          request: { root: brief.root ?? "" },
        });
  const shownCase = (item: CaseDetail): CaseDetail | null => {
    if (!needle || fold(`${item.case_number}\n${item.name}`).includes(needle)) return item;
    const evidence = item.evidence.flatMap((entry) => {
      const names = [entry.evidence_number, entry.display_name];
      if (fold(names.join("\n")).includes(needle)) return [entry];
      const kept = entry.runs.filter((brief) =>
        runMatches(needle, runOf(brief) ?? { run_id: brief.run_id, status: "" }, ...names),
      );
      return kept.length ? [{ ...entry, runs: kept }] : [];
    });
    return evidence.length ? { ...item, evidence } : null;
  };
  const allCases = cases.data ?? [];
  const allLoose = (runs.data ?? []).filter((run) => !linked.has(run.run_id));
  const sortedCases = allCases
    .map(shownCase)
    .filter((item): item is CaseDetail => item !== null)
    .sort((a, b) => koCompare(a.case_number, b.case_number));
  const loose = needle ? allLoose.filter((run) => runMatches(needle, run)) : allLoose;
  const listed = linked.size + allLoose.length;
  const looseTitle = cases.data ? "케이스 없는 처리 작업" : "처리 작업";
  const loading = runs.isPending || cases.isPending;

  return (
    <Modal title="케이스 전환" onClose={onClose} wide>
      {loading && <p aria-busy="true">케이스 목록을 불러오는 중…</p>}
      {runs.isError && <ErrorText>처리 작업 목록을 불러오지 못했습니다.</ErrorText>}
      {cases.isError && <ErrorText>케이스 목록을 불러오지 못했습니다.</ErrorText>}
      {listed > FILTER_FROM || needle ? (
        <div className="case-field">
          <label htmlFor="case-picker-filter">케이스·처리 작업 찾기</label>
          <input
            id="case-picker-filter"
            type="search"
            value={filter}
            placeholder="사건 번호, 이름, 경로, 처리 ID"
            onChange={(event) => setFilter(event.target.value)}
          />
        </div>
      ) : null}
      {needle && sortedCases.length === 0 && loose.length === 0 ? <p>일치하는 케이스가 없습니다.</p> : null}
      {!loading && allCases.length === 0 && allLoose.length === 0 && (
        <p>열린 케이스가 없습니다. 케이스 만들기 또는 케이스 없이 빠른 처리 작업으로 시작하세요.</p>
      )}
      {sortedCases.length > 0 && (
        <ul className="case-tree" aria-label="케이스 › 증거 › 처리 작업">
          {sortedCases.map((item) => (
            <li key={item.case_id}>
              <p className="case-tree-case">
                <strong>{item.case_number}</strong> {item.name !== item.case_number ? item.name : ""}
                <span className="case-reason">
                  {" "}
                  · 증거 {item.evidence_count} · 처리 작업 {item.run_count}
                </span>
              </p>
              {item.evidence.length === 0 ? (
                <p className="case-reason case-tree-empty">증거가 없습니다.</p>
              ) : (
                <ul aria-label={`${item.case_number} 증거`}>
                  {[...item.evidence]
                    .sort((a, b) => koCompare(a.evidence_number, b.evidence_number))
                    .map((evidence) => (
                      <li key={evidence.citation_id}>
                        <p className="case-tree-evidence">
                          증거 {evidence.evidence_number} · {evidence.display_name}
                        </p>
                        {evidence.runs.length === 0 ? (
                          <p className="case-reason case-tree-empty">처리 작업이 없습니다.</p>
                        ) : (
                          <ul aria-label={`증거 ${evidence.evidence_number} 처리 작업`}>
                            {evidence.runs.map((brief) => {
                              const run = runOf(brief);
                              if (!run) {
                                return (
                                  <li key={brief.run_id} className="case-reason">
                                    {brief.run_id} · 목록에서 제거된 처리 작업
                                  </li>
                                );
                              }
                              return (
                                <RunRow
                                  key={brief.run_id}
                                  run={run}
                                  label={`${item.case_number} › ${evidence.evidence_number} › ${runLabel(run)}`}
                                  currentRunId={currentRunId}
                                  onClose={onClose}
                                />
                              );
                            })}
                          </ul>
                        )}
                      </li>
                    ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
      {loose.length > 0 && (
        <section aria-labelledby="case-tree-loose">
          <h3 id="case-tree-loose" className="case-tree-heading">
            {looseTitle}
            {needle ? ` ${formatCount(loose.length)}건` : ""}
          </h3>
          <ul className="case-check-list" aria-label={`${looseTitle} 목록`}>
            {loose.map((run) => (
              <RunRow
                key={run.run_id}
                run={run}
                label={runLabel(run)}
                currentRunId={currentRunId}
                onClose={onClose}
              />
            ))}
          </ul>
        </section>
      )}
    </Modal>
  );
}

function DeletedRunFacts({ runId }: { runId: string }) {
  const { runs } = useRuns();
  const { timezone } = useTimezone();
  const cases = useQuery({ queryKey: ["cases"], queryFn: listCases, enabled: false });
  const run = runs.find((item) => item.run_id === runId);
  const when = run ? lastActivity(run, timezone) : "";
  const owner = (cases.data ?? []).flatMap((item) =>
    item.evidence
      .filter((evidence) => evidence.runs.some((brief) => brief.run_id === runId))
      .map((evidence) => ({ item, evidence })),
  )[0];
  return (
    <dl className="detail-grid" aria-label="삭제할 처리 작업">
      {owner ? (
        <>
          <dt>케이스</dt>
          <dd>
            {owner.item.case_number}
            {owner.item.name !== owner.item.case_number ? ` ${owner.item.name}` : ""} · 증거{" "}
            {owner.evidence.evidence_number}
          </dd>
        </>
      ) : null}
      {run ? (
        <>
          <dt>처리 작업</dt>
          <dd>
            {runLabel(run)} · {STATUS_LABEL[run.status] ?? run.status}
          </dd>
        </>
      ) : null}
      {run?.request?.root ? (
        <>
          <dt>증거 경로</dt>
          <dd className="mono break-all">{run.request.root}</dd>
        </>
      ) : null}
      {when ? (
        <>
          <dt>마지막 활동</dt>
          <dd>{when}</dd>
        </>
      ) : null}
      <dt>처리 ID</dt>
      <dd className="mono break-all">{runId}</dd>
    </dl>
  );
}

export function DeleteCaseDialog({
  runId,
  currentRunId,
  onClose,
  onNotice,
}: {
  runId: string;
  currentRunId: string | null;
  onClose: () => void;
  onNotice?: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const mutation = useMutation({
    mutationFn: () => deleteRun(runId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["runs"] });
      onNotice?.("케이스를 목록에서 제거했습니다.");
      if (runId === currentRunId) window.location.hash = "";
      onClose();
    },
  });
  return (
    <Modal title="케이스 삭제" onClose={onClose}>
      <p>
        이 케이스를 목록에서 제거합니다. 출력 폴더의 파일은 삭제되지 않으며, 같은 폴더를 불러오기로 다시 열 수
        있습니다.
      </p>
      <DeletedRunFacts runId={runId} />
      {mutation.error && (
        <ErrorText>
          {mutation.error instanceof Error ? mutation.error.message : "삭제하지 못했습니다."}
        </ErrorText>
      )}
      <div className="case-actions">
        <button type="button" className="button" onClick={onClose}>
          취소
        </button>
        <button type="button" className="button primary" onClick={() => mutation.mutate()}>
          삭제
        </button>
      </div>
    </Modal>
  );
}
