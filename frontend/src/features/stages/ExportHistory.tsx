import { useQuery } from "@tanstack/react-query";
import { announce } from "../../a11y";
import { downloadFile } from "../../api/client";
import { getRunDashboard } from "../../api/dashboard";
import { Icon } from "../../icons";
import { useTimezone } from "../../state/hooks";
import { writeClipboard } from "../../utils/clipboard";
import { formatTimestamp } from "../../utils/time";
import { useExportCount } from "../case/exports";
import { CardError, CardLoading } from "../dashboard/Card";
import { formatCount } from "../grid/gridUtils";

function useExportHistory(runId: string) {
  const exportCount = useExportCount((s) => s.count);
  return useQuery({
    queryKey: ["export-history", runId, exportCount],
    queryFn: () => getRunDashboard(runId),
    retry: false,
  });
}

export function BundleHash({ runId }: { runId: string }) {
  const bundle = useExportHistory(runId).data?.exports.find((entry) => entry.type === "reviewer-bundle");
  if (!bundle?.sha256) return null;
  const { name, sha256 } = bundle;
  return (
    <p className="report-bundle-hash" data-testid="bundle-sha256">
      <span>{name}의 SHA-256입니다. 따로 적어 두고, 받은 사람이 받은 ZIP의 값과 같은지 확인하게 하세요.</span>
      <code>{sha256}</code>
      <button
        type="button"
        className="button ghost"
        aria-label="리뷰어 번들 SHA-256 복사"
        data-testid="bundle-sha256-copy"
        onClick={() => {
          writeClipboard(sha256).then(
            () => announce("SHA-256을 복사했습니다"),
            (error: unknown) =>
              announce(`복사하지 못했습니다: ${error instanceof Error ? error.message : String(error)}`, {
                politeness: "assertive",
              }),
          );
        }}
      >
        복사
      </button>
    </p>
  );
}

export function ExportHistory({ runId }: { runId: string }) {
  const { timezone } = useTimezone();
  const history = useExportHistory(runId);
  const last = useExportCount((s) => s.last);
  if (history.isPending) return <CardLoading />;
  if (history.isError) return <CardError error={history.error} />;
  const entries = history.data.exports;
  if (entries.length === 0) {
    return (
      <p className="analysis-desc">
        아직 없습니다. 보고서를 내보내거나 목록에서 선택한 항목을 내보내면 여기에 쌓입니다.
      </p>
    );
  }
  const made =
    last?.runId === runId
      ? (entries.find((entry) => entry.type === last.kind && entry.name === last.file) ??
        entries.find((entry) => entry.type === last.kind))
      : undefined;
  return (
    <table className="data-table is-dense" aria-label="내보내기 이력">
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
          <tr
            key={`${entry.type}:${entry.name}`}
            {...(entry === made
              ? { className: "selected", ref: (row) => row?.scrollIntoView?.({ block: "center" }) }
              : {})}
          >
            <td>{entry.label || entry.type}</td>
            <td className="mono break-all">{entry.name}</td>
            <td>{formatTimestamp(entry.created_at, timezone)}</td>
            <td>
              {entry === made ? "방금 내보냄 · " : ""}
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
