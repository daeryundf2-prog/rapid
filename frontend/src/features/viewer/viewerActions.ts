import { announce } from "../../a11y";
import { fetchSourceBlob, isArchiveEntryPath } from "../../api/viewer";
import type { GridRow } from "../../contracts/collection";
import type { MarkAction, ViewerTarget } from "../../contracts/viewer";
import { resolveCaseLink } from "../case/caseLink";
import { currentTimezone } from "../grid/columns/common";
import { storeNotice } from "../grid/reviewActions";
import { applyMark, buildCitation, MARK_LABELS } from "./citation";
import { type ViewerController, writeClipboard } from "./commands";
import { layoutFields } from "./fieldSheets";
import { PARTIAL_COPY_REASON } from "./fullRecord";
import { targetKey } from "./history";
import { baseName } from "./targetTitle";
import { errorText } from "./useAsync";

interface ViewerActionsInput {
  target: ViewerTarget | null;
  row: GridRow | null;
  highlight: ViewerTarget["highlight"];
  partial: boolean;
  ensureSha256: () => Promise<string | null>;
  onMarked: (key: string, label: string) => void;
}

type HistoryActions = "back" | "forward" | "canBack" | "canForward";

export function viewerActions({
  target,
  row,
  highlight,
  partial,
  ensureSha256,
  onMarked,
}: ViewerActionsInput): Omit<ViewerController, HistoryActions> {
  return {
    getTarget: () => target,
    openOriginal: async () => {
      if (!target?.sourcePath) return;
      try {
        const blob = await fetchSourceBlob(target.runId, target.sourcePath);
        // Bytes only: were the link ever navigated instead of downloaded, an evidence HTML/SVG
        // would otherwise run as a document in the console's origin (a blob: URL shares it).
        const url = URL.createObjectURL(blob.slice(0, blob.size, "application/octet-stream"));
        const anchor = document.createElement("a");
        anchor.href = url;
        // An archive member downloads as itself (source-file streams the member's bytes).
        anchor.download = baseName(target.sourcePath);
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60_000);
        announce(`원본 다운로드 요청: ${anchor.download}`);
      } catch (error) {
        announce(`원본 열기 실패: ${errorText(error)}`);
      }
    },
    copyHash: async () => {
      try {
        const sha = await ensureSha256();
        if (!sha) throw new Error("SHA-256을 계산하지 못했습니다.");
        await writeClipboard(sha);
        announce(
          `${isArchiveEntryPath(target?.sourcePath ?? "") ? "컨테이너(ZIP)의 " : ""}SHA-256을 복사했습니다: ${sha.slice(0, 12)}…`,
        );
      } catch (error) {
        announce(`해시 복사 실패: ${errorText(error)}`);
      }
    },
    copyPath: async () => {
      if (!target?.sourcePath) return;
      try {
        await writeClipboard(target.sourcePath);
        announce("경로를 복사했습니다.");
      } catch (error) {
        announce(`경로 복사 실패: ${errorText(error)}`);
      }
    },
    copyCitation: async () => {
      if (!target) return;
      try {
        let sha: string | null = null;
        let hashFailure = "";
        if (target.sourcePath) {
          try {
            sha = await ensureSha256();
          } catch (error) {
            hashFailure = errorText(error);
          }
        }
        // WHY: a citation must never pass for a hashed one: without the file's sha256 the evidence field stays machine-readable (sha256=none) and a separate 해시= field says why, in Korean.
        const unhashed = Boolean(target.sourcePath) && !sha;
        const hashNote = unhashed ? `; 해시=없음${hashFailure ? "(계산 실패)" : ""}` : "";
        // The case prefix (사건/증거) must be known first (the viewer window loads it on demand).
        await resolveCaseLink(target.runId);
        const citation = buildCitation(
          { ...target, highlight },
          unhashed ? "none" : sha,
          row,
          currentTimezone(),
        );
        await writeClipboard(citation + hashNote);
        announce(
          sha || !target.sourcePath
            ? "인용을 복사했습니다."
            : `인용을 해시 없이 복사했습니다${hashFailure ? ` — 해시 계산 실패: ${hashFailure}` : ""}.`,
        );
      } catch (error) {
        announce(`인용 복사 실패: ${errorText(error)}`);
      }
    },
    recordJsonReason: () => {
      if (!row) return "뷰어에 표시된 레코드가 없습니다.";
      return partial ? PARTIAL_COPY_REASON : undefined;
    },
    copyRecordJson: async () => {
      if (!row || partial) return;
      const details = row.fields.details;
      const record = details && typeof details === "object" ? details : layoutFields(row);
      try {
        await writeClipboard(JSON.stringify(record, null, 2));
        announce("레코드 JSON을 복사했습니다.");
      } catch (error) {
        announce(`복사 실패: ${errorText(error)}`);
      }
    },
    mark: async (action: MarkAction) => {
      if (!target) return false;
      try {
        const result = await applyMark(target, action, row);
        onMarked(targetKey(target), MARK_LABELS[action]);
        announce(`표시됨: ${MARK_LABELS[action]}${storeNotice(result)}`);
        // The viewer window (U-F2) tells the main window to refresh its grid's review data.
        window.dispatchEvent(
          new CustomEvent("rapidtriage:viewer-marked", { detail: { runId: target.runId } }),
        );
        return true;
      } catch (error) {
        announce(`표시 실패: ${errorText(error)}`);
        return false;
      }
    },
  };
}
