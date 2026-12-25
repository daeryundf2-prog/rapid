import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { type BrowseEntry, type BrowseScope, browseDirectory } from "../../api/browse";
import { WaitPanel } from "../../components/WaitPanel";
import { Icon } from "../../icons";
import { ErrorText } from "./ErrorText";

/**
 * Server-side path picker over GET /api/browse.
 *
 * A listing with `at_roots` is root-confined: the analysis dialog's run scope, or the
 * server roots the operator set (RAPIDTRIAGE_ANALYSIS_ROOTS / _OUTPUT_ROOTS, always under
 * `--remote`). Its top level is the root list; it never goes above a root.
 */
export function BrowsePanel({
  initialPath,
  directoriesOnly = false,
  filesOnly = false,
  scope,
  onPick,
}: {
  initialPath?: string;
  /** import dialog: only folders are valid selections. */
  directoriesOnly?: boolean;
  /** A file is the selection (e.g. a disk image / $MFT): folders only navigate. */
  filesOnly?: boolean;
  /**
   * Analysis dialogs: list only the run's allowed roots (top level = the roots themselves;
   * never above them, never the user's home folder).
   */
  scope?: BrowseScope;
  onPick: (path: string, kind: BrowseEntry["kind"]) => void;
}) {
  const [atDrives, setAtDrives] = useState(!initialPath?.trim());
  const [path, setPath] = useState<string | null>(initialPath?.trim() ? initialPath.trim() : null);
  const listing = useQuery({
    queryKey: ["browse", path, scope?.name ?? null, scope?.runId ?? null],
    queryFn: () => browseDirectory(path, false, scope),
    retry: false,
  });

  if (listing.isPending) return <WaitPanel label="폴더를 불러오는 중…" />;
  if (listing.isError) {
    return (
      <div className="case-browse-wrap">
        <ErrorText>
          폴더를 불러오지 못했습니다:{" "}
          {listing.error instanceof Error ? listing.error.message : "알 수 없는 오류"}
        </ErrorText>
        {path !== null ? (
          // A typed path outside the allowed roots (403): start again from the roots.
          <button type="button" className="button" onClick={() => setPath(null)}>
            {scope ? "허용 루트 목록 보기" : "처음 목록 보기"}
          </button>
        ) : null}
      </div>
    );
  }
  const data = listing.data;
  const confined = Boolean(scope) || data.at_roots !== undefined;
  const atRoots = confined && (data.at_roots === true || (path === null && !data.path));
  // WHY: a drive has no parent folder, and evidence is usually on another drive than the user's home folder.
  const drives = confined ? [] : data.roots.map((root) => (typeof root === "string" ? root : root.path));
  const open = (next: string | null) => {
    setAtDrives(false);
    setPath(next);
  };
  if (atDrives && drives.length > 1) {
    return (
      <div className="case-browse-wrap">
        <strong>드라이브</strong>
        <ul
          className="case-browse"
          aria-label="드라이브 목록"
          style={{ listStyle: "none", margin: 0, padding: 0 }}
        >
          {[...drives, ...(data.home ? [data.home] : [])].map((place) => (
            <li key={place}>
              <button type="button" onClick={() => open(place)}>
                <Icon name={place === data.home ? "folder" : "hard-drive"} />
                <span>{place}</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    );
  }
  return (
    <div className="case-browse-wrap">
      <div className="case-actions" style={{ justifyContent: "space-between" }}>
        {atRoots ? (
          <strong data-testid="browse-roots-title">{data.scope_label || "허용 루트"}</strong>
        ) : (
          <code>{data.path}</code>
        )}
        <span>
          {data.parent ? (
            <button type="button" className="button" onClick={() => setPath(data.parent)}>
              상위 폴더
            </button>
          ) : drives.length > 1 ? (
            <button type="button" className="button" onClick={() => setAtDrives(true)}>
              드라이브 목록
            </button>
          ) : confined && !atRoots ? (
            <button type="button" className="button" onClick={() => setPath(null)}>
              허용 루트 목록
            </button>
          ) : null}{" "}
          {filesOnly || atRoots ? null : (
            <button type="button" className="button" onClick={() => onPick(data.path, "directory")}>
              이 폴더 선택
            </button>
          )}
        </span>
      </div>
      {atRoots && data.entries.length === 0 ? (
        <p className="case-reason">
          {scope ? "이 처리 작업에 허용된 루트가 없습니다." : "서버에 허용된 루트가 없습니다."}
        </p>
      ) : null}
      <ul
        className="case-browse"
        aria-label={atRoots ? "허용 루트" : filesOnly ? "파일 목록" : "폴더 목록"}
        style={{ listStyle: "none", margin: 0, padding: 0 }}
      >
        {data.entries
          .filter((entry) => !directoriesOnly || entry.kind === "directory")
          .map((entry) => (
            <li key={entry.path}>
              <button
                type="button"
                title={entry.path}
                onClick={() =>
                  entry.kind === "directory" ? setPath(entry.path) : onPick(entry.path, entry.kind)
                }
                onDoubleClick={() =>
                  filesOnly && entry.kind === "directory" ? undefined : onPick(entry.path, entry.kind)
                }
              >
                <Icon name={entry.kind === "directory" ? "folder" : "file"} />
                <span>{entry.name}</span>
                {entry.evidence_candidate && entry.kind === "file" && (
                  <span className="badge info">증거</span>
                )}
              </button>
            </li>
          ))}
        {data.truncated && <li className="case-reason">항목이 많아 일부만 표시했습니다.</li>}
      </ul>
    </div>
  );
}
