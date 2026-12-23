import { useQuery } from "@tanstack/react-query";
import { announce } from "../../a11y";
import { downloadFile } from "../../api/client";
import { getRunDashboard } from "../../api/dashboard";
import { Icon } from "../../icons";
import { useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { useExportCount } from "../case/exports";
import { CardError, CardLoading } from "../dashboard/Card";
import { formatCount } from "../grid/gridUtils";

export function ExportHistory({ runId }: { runId: string }) {
  const { timezone } = useTimezone();
  const exportCount = useExportCount((s) => s.count);
  const history = useQuery({
    queryKey: ["export-history", runId, exportCount],
    queryFn: () => getRunDashboard(runId),
    retry: false,
  });
  if (history.isPending) return <CardLoading />;
  if (history.isError) return <CardError error={history.error} />;
  const entries = history.data.exports;
  if (entries.length === 0) {
    return (
      <p className="analysis-desc">
        아직 없습니다. 보고서를 내보내거나 목록에서 선택한 행을 추출하면 여기에 쌓입니다.
      </p>
    );
  }
  return (
    <table className="data-table" aria-label="내보내기 이력">
      <thead>
        <tr>
          <th scope="col">종류</th>
          <th scope="col">파일</th>
          <th scope="col">시각</th>
          <th scope="col">상태</th>
          <th scope="col">
            <span className="visually-hidden">내려받기</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry) => (
          <tr key={`${entry.type}:${entry.name}`}>
            <td>{entry.label || entry.type}</td>
            <td className="mono break-all">{entry.name}</td>
            <td>{formatTimestamp(entry.created_at, timezone)}</td>
            <td>
              {entry.status}
              {typeof entry.item_count === "number" ? ` · ${formatCount(entry.item_count)}건` : ""}
            </td>
            <td>
              <button
                type="button"
                className="button ghost icon-only"
                aria-label={`${entry.name} 내려받기`}
                onClick={() => {
                  downloadFile(entry.download_url, entry.name).catch((error: unknown) =>
                    announce(`내려받기 실패: ${error instanceof Error ? error.message : String(error)}`, {
                      politeness: "assertive",
                    }),
                  );
                }}
              >
                <Icon name="download" />
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
