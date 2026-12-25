import type { RunListItem } from "../api/runs";
import { serializeRoute } from "../router";
import { SupportFile } from "./SupportFile";
import "./runFailure.css";

type FailedRun = Pick<RunListItem, "run_id" | "failure" | "error" | "problem_counts">;

export function RunFailureNote({ run, inList = false }: { run: FailedRun; inList?: boolean }) {
  const { failure } = run;
  if (!failure) return null;
  return (
    <div className={`run-failure${inList ? " is-row" : ""}`} data-testid="run-failure">
      <p className="run-failure-cause" title={inList ? failure.cause : undefined}>
        {failure.cause}
      </p>
      <p className="run-failure-action">{failure.action}</p>
      {inList ? null : <SupportFile runId={run.run_id} />}
      <details className="fold">
        <summary>오류 코드</summary>
        <p className="mono">{failure.code}</p>
        {run.error ? <p className="run-failure-raw">프로그램이 남긴 문장: {run.error}</p> : null}
        {inList ? <SupportFile runId={run.run_id} /> : null}
      </details>
    </div>
  );
}

export function problemCountText(counts: RunListItem["problem_counts"]): string {
  const parts = [
    ["오류", counts?.error ?? 0],
    ["경고", counts?.warning ?? 0],
  ] as const;
  return parts.flatMap(([label, n]) => (n > 0 ? [`${label} ${n.toLocaleString("ko-KR")}`] : [])).join(" · ");
}

export function RunIssues({ run, name }: { run: FailedRun; name: string }) {
  const problems = problemCountText(run.problem_counts);
  if (!run.failure && !problems) return null;
  return (
    <div className="run-issues">
      <RunFailureNote run={run} inList />
      {problems ? (
        <a
          className="run-problem-link"
          data-testid="run-problem-link"
          href={serializeRoute({ runId: run.run_id, collection: "process" })}
          aria-label={`${name} 처리 문제 ${problems}, 처리 화면에서 보기`}
        >
          처리 문제: {problems}
        </a>
      ) : null}
    </div>
  );
}
