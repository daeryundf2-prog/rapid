import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useArtifactRunRevision, useRoute } from "../../state/hooks";
import { formatCount } from "../grid/gridUtils";
import { artifactFamilyRowsRoute } from "../views/artifactFamilyRows";
import { CardError, CardLoading } from "./Card";
import "./artifactFamilyChart.css";

interface FamilyCount {
  id: string;
  label: string;
  count: number;
}

interface FamilyCounts {
  total_rows: number;
  /** Descending row count, then catalogue id for ties. */
  families: FamilyCount[];
  unclassified_types: { artifact_type: string | null; count: number }[];
}

const INDIVIDUAL_BARS = 5;

export function ArtifactFamilyChart({ runId }: { runId: string }) {
  const { navigate } = useRoute();
  const revision = useArtifactRunRevision(runId);
  const query = useQuery({
    queryKey: ["artifact-family-counts", runId, revision],
    queryFn: ({ signal }) =>
      api<FamilyCounts>(`/api/runs/${encodeURIComponent(runId)}/artifact-family-counts`, { signal }),
    staleTime: 60_000,
    retry: false,
  });

  if (query.isPending) return <CardLoading label="계열별 행 수를 집계하는 중…" />;
  if (query.isError) {
    return (
      <>
        <CardError error={query.error} />
        <button type="button" className="button" onClick={() => void query.refetch()}>
          집계 다시 시도
        </button>
      </>
    );
  }

  const { families, total_rows: total, unclassified_types: unknownTypes } = query.data;
  const remaining = families.slice(INDIVIDUAL_BARS);
  const bars = families
    .slice(0, INDIVIDUAL_BARS)
    .map(({ id, label, count }) => ({ ids: [id], label, count }));
  if (remaining.length) {
    bars.push({
      ids: remaining.map(({ id }) => id),
      label: "기타",
      count: remaining.reduce((sum, { count }) => sum + count, 0),
    });
  }
  const max = Math.max(0, ...bars.map(({ count }) => count));
  const openRows = (ids: string[]) => navigate(artifactFamilyRowsRoute(runId, ids));

  return (
    <div className="family-chart">
      <p className="family-chart-scope">전체 처리 작업 기준 · 아티팩트 {formatCount(total)}행</p>
      {total === 0 ? (
        <p className="dash-note">집계할 아티팩트 행이 없습니다.</p>
      ) : (
        <>
          <div className="family-chart-axis">
            <span>공통 눈금 · 0행</span>
            <span>{formatCount(max)}행</span>
          </div>
          <ul className="dash-days" aria-label="계열별 아티팩트 행 수">
            {bars.map(({ label, ids, count }) => (
              <li key={ids.join(",")}>
                <button
                  data-testid="artifact-family-chart.button.open-rows"
                  type="button"
                  className="family-chart-bar"
                  aria-label={`${label} ${formatCount(count)}행 열기`}
                  onClick={() => openRows(ids)}
                >
                  <span>{label}</span>
                  <span>{formatCount(count)}행</span>
                  <span className="dash-day-track" aria-hidden="true">
                    <span className="dash-day-fill" style={{ width: `${(count / max) * 100}%` }} />
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {remaining.length > 0 && (
            <p className="dash-note">
              기타는 행 수 상위 {INDIVIDUAL_BARS}개 다음의 {formatCount(remaining.length)}개 계열을 합친
              값입니다. 동률이면 계열 ID 순으로 표시합니다.
            </p>
          )}
          <details>
            <summary>{remaining.length ? "계열별 표와 기타 내역" : "계열별 표"}</summary>
            <table className="data-table dash-table">
              <caption className="visually-hidden">전체 처리 작업의 계열별 아티팩트 행 수</caption>
              <thead>
                <tr>
                  <th scope="col">계열</th>
                  <th scope="col" className="num">
                    행 수
                  </th>
                  {remaining.length > 0 && <th scope="col">막대</th>}
                </tr>
              </thead>
              <tbody>
                {families.map(({ id, label, count }, index) => (
                  <tr key={id}>
                    <th scope="row">
                      <button
                        data-testid="artifact-family-chart.button.open-rows-2"
                        type="button"
                        className="dash-link"
                        aria-label={`${label} 원본 행 열기`}
                        onClick={() => openRows([id])}
                      >
                        {label}
                      </button>
                    </th>
                    <td className="num">{formatCount(count)}</td>
                    {remaining.length > 0 && <td>{index >= INDIVIDUAL_BARS ? "기타" : label}</td>}
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th scope="row">합계</th>
                  <td className="num">{formatCount(total)}</td>
                  {remaining.length > 0 && <td />}
                </tr>
              </tfoot>
            </table>
          </details>
          {unknownTypes.length > 0 && (
            <details>
              <summary>미분류 유형 내역</summary>
              <ul>
                {unknownTypes.map(({ artifact_type, count }) => (
                  <li key={JSON.stringify(artifact_type)}>
                    {artifact_type || "유형 없음"} · {formatCount(count)}행
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
      <p className="dash-note">
        파서가 기록한 유형을 계열 목록과 대조합니다(접미사, 정확한 유형, 접두사 순). 대응하는 계열이 없으면
        미분류입니다. 같은 파일이나 활동에서 나온 행도 각각 1행으로 셉니다.
      </p>
    </div>
  );
}
