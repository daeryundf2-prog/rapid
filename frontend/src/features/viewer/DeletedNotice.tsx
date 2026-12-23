import type { GridRow } from "../../contracts/collection";

const REUSED_CONTENT = "저장 위치를 지금 다른 파일이 쓰고 있어 아래 내용이 이 파일의 것이 아닐 수 있습니다.";

interface DeletedFacts {
  originalPath: string;
  limits: string[];
}

export function deletedFacts(row: GridRow | null): DeletedFacts | null {
  if (row?.fields.deletion !== "deleted" && row?.fields.fileDeleted !== true) return null;
  const recovery = row.fields.recoveryInfo;
  const limits =
    recovery && typeof recovery === "object" ? (recovery as Record<string, unknown>).limitations : null;
  const reused = row.fields.contentState === "reused" || row.fields.contentState === "partly-reused";
  return {
    originalPath: typeof row.fields.originalPath === "string" ? row.fields.originalPath : "",
    limits: Array.isArray(limits)
      ? limits.filter((item): item is string => typeof item === "string")
      : reused
        ? [REUSED_CONTENT]
        : [],
  };
}

/** WHY: shown above the tabs in every mode: the bytes below can be a deleted file's, or another file's by now. */
export function DeletedNotice({ row }: { row: GridRow | null }) {
  const facts = deletedFacts(row);
  if (!facts) return null;
  return (
    <div className="meta-banner deleted-notice" data-tone="danger" role="note" data-testid="viewer-deleted">
      <strong>삭제됨</strong>
      {facts.limits.map((limit) => (
        <span key={limit}> {limit.replace(/^삭제된 파일입니다\. /, "")}</span>
      ))}
      {facts.originalPath ? (
        <p className="viewer-break">
          삭제 전 경로: <span className="mono">{facts.originalPath}</span>
        </p>
      ) : null}
    </div>
  );
}
