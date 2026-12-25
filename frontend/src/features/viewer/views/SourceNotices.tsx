import { useEffect } from "react";
import { announce } from "../../../a11y/announcer";
import type { SourceMetadata, SourcePreview } from "../../../api/viewer";
import type { ViewerTarget } from "../../../contracts/viewer";
import { shownPath } from "../../../state/evidenceView";
import { isSourceMissing } from "../evidenceInfo";
import { isDirectoryTarget } from "../modes";

interface SourceNoticesProps {
  target: ViewerTarget;
  preview: SourcePreview | null;
  metadata: SourceMetadata | null;
  metadataError: string | null;
}

export function SourceNotices({ target, preview, metadata, metadataError }: SourceNoticesProps) {
  const directory = isDirectoryTarget(target, preview) || metadata?.is_directory === true;
  const missing = !directory && Boolean(target.sourcePath) && isSourceMissing(metadataError);
  useEffect(() => {
    if (missing) announce("원본 파일이 이 PC에 없습니다", { politeness: "assertive" });
  }, [missing]);
  if (missing) {
    return (
      <p className="meta-notice" data-testid="source-missing">
        원본 파일이 이 PC의 다음 위치에 없습니다:{" "}
        <span className="mono viewer-break">{target.sourcePath}</span>
      </p>
    );
  }
  if (!directory) return null;
  return (
    <p className="meta-notice" data-testid="directory-info">
      디렉터리입니다. 미리보기와 해시가 없습니다. 디렉터리 안의 파일을 선택하세요. 경로:{" "}
      <span className="mono viewer-break">
        {target.sourcePath ? shownPath(target.sourcePath, target.runId) : ""}
      </span>
    </p>
  );
}
