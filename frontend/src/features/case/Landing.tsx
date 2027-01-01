import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { type CaseDetail, listCases } from "../../api/cases";
import { setAuthToken } from "../../api/client";
import { shownRunStatus } from "../../api/runs";
import { RUNS_QUERY_KEY, type RunWithProgress } from "../../api/runsProgress";
import { RUN_MODE_LABEL, runDisplayName } from "../../app/collections";
import { CommandButton } from "../../commands/CommandButton";
import { StatusBadge, statusLabel } from "../../components/Badge";
import { MiddlePath } from "../../components/MiddlePath";
import { RunIssues } from "../../components/RunFailure";
import { Icon } from "../../icons";
import { serializeRoute } from "../../router";
import { BrandMark } from "../../shell/BrandMark";
import { useRuns, useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { ErrorState } from "../views/ViewState";
import { useCaseDialogs } from "./dialogs";
import { ProcessingSummary } from "./ProcessingSummary";
import { runDeleteBlockedReason } from "./runDeleteRule";
import "./case.css";

/** Recent cases listed on the landing (latest activity first). */
export const LANDING_RECENT_COUNT = 6;

/** Text of the run without a case (quick runs, samples). */
export const NO_CASE_LABEL = "케이스 미지정";

function TokenForm({ onSaved }: { onSaved: () => void }) {
  const [value, setValue] = useState("");
  const hintId = useId();
  return (
    <form
      className="landing-token"
      data-testid="token-gate"
      onSubmit={(event) => {
        event.preventDefault();
        if (!value.trim()) return;
        setAuthToken(value.trim());
        onSaved();
      }}
    >
      <p id={hintId} className="landing-note">
        이 창은 전에 켠 Rapid의 화면입니다. 프로그램을 다시 켜면(Windows는 start-rapidtriage.bat) 쓸 수 있는
        화면이 새로 열리니 이 창은 닫아도 됩니다. 서버 관리자에게 API 토큰을 받았다면 아래에 붙여넣으세요.
      </p>
      <div className="landing-token-row">
        <input
          type="password"
          value={value}
          onChange={(event) => setValue(event.target.value)}
          placeholder="API 토큰"
          aria-label="API 토큰"
          aria-describedby={hintId}
          // biome-ignore lint/a11y/noAutofocus: the token is the only thing this screen asks for
          autoFocus
        />
        <button type="submit" className="button primary roomy">
          연결
        </button>
      </div>
    </form>
  );
}

type CaseRunLink = { caseNumber: string; caseName: string; evidenceNumber: string };

/** Case number, name and evidence number of every run started for a case (AXIOM adoption E1). */
export function caseIndex(
  cases: readonly Pick<CaseDetail, "case_number" | "name" | "evidence">[] | undefined,
): Map<string, CaseRunLink> {
  const index = new Map<string, CaseRunLink>();
  for (const item of cases ?? []) {
    for (const evidence of item.evidence ?? []) {
      for (const run of evidence.runs ?? []) {
        index.set(run.run_id, {
          caseNumber: item.case_number,
          caseName: item.name,
          evidenceNumber: evidence.evidence_number,
        });
      }
    }
  }
  return index;
}

export interface RecentCaseRow {
  /** Case number (사건 번호), or "케이스 없음" for a quick run; "" while the case list loads. */
  number: string;
  /** What the analyst recognises: the case name, else the evidence folder name. Never cut. */
  name: string;
  /** Evidence number (E-001) of a case run. */
  evidence: string;
  /** Last activity: the run's last update, else its start (ISO). */
  activeAt: string;
  mode: string;
}

/**
 * One recent-case row (F29): the case number and name first, the run's mode and last activity
 * second, the evidence path last. A case named like its number shows the evidence folder as the
 * name, so the line never repeats itself.
 */
export function recentCaseRow(
  run: Pick<RunWithProgress, "run_id" | "created_at" | "updated_at" | "request">,
  cases: ReadonlyMap<string, CaseRunLink> | null,
): RecentCaseRow {
  const link = cases?.get(run.run_id);
  const folder = runDisplayName(run);
  const caseName = link?.caseName?.trim() ?? "";
  return {
    number: cases ? (link?.caseNumber ?? NO_CASE_LABEL) : "",
    name: caseName && caseName !== link?.caseNumber ? caseName : folder,
    evidence: link?.evidenceNumber ?? "",
    activeAt: String(run.updated_at || run.created_at || ""),
    mode: RUN_MODE_LABEL[String(run.request?.mode ?? "")] ?? String(run.request?.mode ?? ""),
  };
}

function RecentCases() {
  const { runs, runsStatus } = useRuns();
  const queryClient = useQueryClient();
  const { timezone } = useTimezone();
  const confirmDelete = useCaseDialogs((s) => s.confirmDelete);
  const cases = useQuery({ queryKey: ["cases"], queryFn: listCases, retry: false });
  const index = cases.data ? caseIndex(cases.data) : null;
  const [showAll, setShowAll] = useState(false);
  const all = [...runs]
    .map((run) => ({ run, row: recentCaseRow(run, index) }))
    .sort((a, b) => b.row.activeAt.localeCompare(a.row.activeAt));
  const recent = showAll ? all : all.slice(0, LANDING_RECENT_COUNT);
  const lead = shownRunStatus(recent[0]?.run ?? {});
  return (
    <section className="landing-recent" aria-labelledby="landing-recent-title">
      <h2 id="landing-recent-title" className="landing-section-title">
        최근 케이스
      </h2>
      {recent[0]?.run.status === "completed" ? (
        <ProcessingSummary
          runId={recent[0].run.run_id}
          name={recent[0].row.name}
          later={lead === "completed" ? undefined : statusLabel(lead)}
        />
      ) : null}
      {recent.length === 0 ? (
        runsStatus === "error" ? (
          <div data-testid="landing-recent-error">
            <ErrorState
              message="최근 케이스 목록을 불러오지 못했습니다."
              onRetry={() => void queryClient.invalidateQueries({ queryKey: RUNS_QUERY_KEY })}
            />
          </div>
        ) : runsStatus === "loading" ? (
          <p className="landing-note" aria-busy="true" data-testid="landing-recent-loading">
            최근 케이스를 불러오는 중…
          </p>
        ) : (
          <p className="landing-note">
            아직 케이스가 없습니다. 케이스를 만들거나 케이스 없이 바로 처리·샘플로 시작하세요.
          </p>
        )
      ) : (
        <ul className="landing-cases">
          {recent.map(({ run, row }) => {
            const when = row.activeAt ? formatTimestamp(row.activeAt, timezone, { precision: "minute" }) : "";
            const removeBlocked = runDeleteBlockedReason(String(run.status));
            return (
              <li key={run.run_id}>
                <a
                  className="landing-case"
                  href={serializeRoute({ runId: run.run_id, collection: "intake" })}
                  title={(!run.received_sha256 && run.request?.root) || run.run_id}
                >
                  <span className="landing-case-title">
                    {row.number ? <span className="landing-case-number">{row.number}</span> : null}
                    <span className="landing-case-name">{row.name}</span>
                  </span>
                  <StatusBadge status={shownRunStatus(run)} />
                  <span className="landing-case-meta">
                    {when ? <span>마지막 활동 {when}</span> : null}
                    {row.mode ? <span>{row.mode}</span> : null}
                    {run.direct_read ? <span data-testid="landing-direct-read">직접 읽기</span> : null}
                    <span>
                      처리 ID <span className="mono">{run.run_id.slice(0, 8)}</span>
                    </span>
                  </span>
                  {/* The evidence (number + root) last, the path cut in the middle (review #21). */}
                  {run.request?.root ? (
                    <span className="landing-case-evidence">
                      {row.evidence ? <span className="landing-case-evidence-no">{row.evidence}</span> : null}
                      {run.received_sha256 ? (
                        <span>{runDisplayName(run)} (이 PC에 없음)</span>
                      ) : (
                        <MiddlePath path={run.request.root} whole className="landing-case-path" />
                      )}
                    </span>
                  ) : null}
                </a>
                <RunIssues run={run} name={row.name} />
                {/* Remove the row from the list (the output folder stays; 케이스 열기 reopens it).
                    A queued/running run is not offered for removal (D30-12): deleting it would drop
                    its status and output-folder claim while the worker still runs. The reason is the
                    tooltip and the accessible description, not a line under the row. */}
                <button
                  type="button"
                  className="landing-case-remove"
                  aria-label={`${row.name} 목록에서 지우기`}
                  aria-disabled={removeBlocked ? true : undefined}
                  aria-describedby={removeBlocked ? `landing-remove-${run.run_id}` : undefined}
                  title={removeBlocked ?? "목록에서 지우기"}
                  onClick={() => {
                    if (!removeBlocked) confirmDelete(run.run_id);
                  }}
                >
                  <Icon name="trash" />
                </button>
                {removeBlocked ? (
                  <span id={`landing-remove-${run.run_id}`} className="visually-hidden">
                    {removeBlocked}
                  </span>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      {all.length > LANDING_RECENT_COUNT ? (
        <button type="button" className="button" aria-expanded={showAll} onClick={() => setShowAll(!showAll)}>
          {showAll ? "접기" : `더 보기 (${all.length - LANDING_RECENT_COUNT}개)`}
        </button>
      ) : null}
    </section>
  );
}

export function Landing({
  tokenRequired = false,
  onTokenSaved,
}: {
  tokenRequired?: boolean;
  onTokenSaved?: () => void;
}) {
  return (
    <div className="landing" data-testid="landing">
      <section className="landing-panel" aria-labelledby="landing-title">
        {tokenRequired ? (
          <>
            <div className="landing-head">
              <BrandMark size={40} />
              <div>
                <h1 id="landing-title" className="landing-title">
                  Rapid
                </h1>
                <p className="landing-sub">디지털 증거 선별·분석 콘솔</p>
              </div>
            </div>
            <TokenForm onSaved={() => onTokenSaved?.()} />
          </>
        ) : (
          <>
            <h1 id="landing-title" className="visually-hidden">
              Rapid
            </h1>
            {/* One primary start; the other ways to start are grouped, quieter (F29). */}
            <div className="landing-actions">
              <CommandButton
                command="case.create"
                label="케이스 만들기"
                variant="primary"
                className="roomy"
                testId="landing-create"
              />
              <fieldset className="landing-secondary" aria-label="다른 시작 방법">
                <CommandButton
                  command="case.switch"
                  label="케이스 열기"
                  variant="ghost"
                  className="roomy"
                  testId="landing-open"
                />
                <CommandButton
                  command="case.run"
                  label="케이스 없이 바로 처리"
                  variant="ghost"
                  className="roomy"
                  testId="landing-run"
                />
                <CommandButton
                  command="case.file.import"
                  label="사건 파일 가져오기"
                  variant="ghost"
                  className="roomy"
                  testId="landing-case-file"
                />
                <CommandButton
                  command="case.sample"
                  label="샘플"
                  variant="ghost"
                  className="roomy"
                  testId="landing-sample"
                />
              </fieldset>
            </div>
            <RecentCases />
          </>
        )}
      </section>
    </div>
  );
}
