import type { GridRow } from "../../contracts/collection";

interface DeletedFacts {
  originalPath: string;
  limits: string[];
}

export function deletedFacts(row: GridRow | null): DeletedFacts | null {
  if (row?.fields.deletion !== "deleted" && row?.fields.fileDeleted !== true) return null;
  const recovery = row.fields.recoveryInfo;
  const limits =
    recovery && typeof recovery === "object" ? (recovery as Record<string, unknown>).limitations : null;
  return {
    originalPath: typeof row.fields.originalPath === "string" ? row.fields.originalPath : "",
    limits: Array.isArray(limits) ? limits.filter((item): item is string => typeof item === "string") : [],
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
