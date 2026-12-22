import type { GridRow } from "../../../contracts/collection";
import type { Command } from "../../../contracts/command";
import { runDisabledReason } from "../../analysis/commands";
import { useAnalysisStore } from "../../analysis/store";
import { type GridCommandHost, NO_ROW } from "./host";

/** "선택 행 OCR 실행" (plan analysis-workbench-p1 §3.2 ocr-batch `target.locators`). */
export const OCR_SELECTED_COMMAND = "grid.ocrSelected";

/** The row menu's OCR entry: the right-clicked row, or the selection only when it holds that row. */
export const ROW_OCR_COMMAND = "grid.row.ocr";

export const OCR_NO_IMAGE_REASON = "선택한 행에 이미지가 없습니다.";

export const OCR_COLLECTION_REASON = "파일·아티팩트 목록에서만 선택 행 OCR을 실행할 수 있습니다.";

export const OCR_MAX_IMAGES = 1000;

export const OCR_TOO_MANY_REASON = "한 번에 1,000장까지 OCR할 수 있습니다";

/** The media collector's decoded-picture type (`media-image-unreadable` / video / audio rows are not OCR input). */
const IMAGE_ARTIFACT_TYPES = new Set(["media-image"]);

const IMAGE_EXTENSIONS = new Set(["jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic"]);

/**
 * OCR locator of an image row: files → `/candidates/<n>`, media-image artifacts →
 * `/artifacts/<n>`; null for anything else.
 */
export function ocrLocatorOf(row: GridRow): string | null {
  const extOf = (value: string | null | undefined) =>
    /\.([A-Za-z0-9]+)$/.exec(value ?? "")?.[1]?.toLowerCase() ?? "";
  if (row.ref.collection === "artifacts") {
    if (row.ref.kind !== "media-image" || !/^\/artifacts\/\d+$/.test(row.ref.locator)) return null;
    // Only picture rows: an image artifact type, or an image file extension.
    const type = row.artifactType ?? "";
    const pictured = type ? IMAGE_ARTIFACT_TYPES.has(type) : IMAGE_EXTENSIONS.has(extOf(row.sourcePath));
    return pictured ? row.ref.locator : null;
  }
  if (row.ref.collection !== "files" || !/^\/candidates\/\d+$/.test(row.ref.locator)) return null;
  const field = typeof row.fields.extension === "string" ? row.fields.extension : "";
  const ext = (field || /\.([A-Za-z0-9]+)$/.exec(row.sourcePath ?? row.title)?.[1] || "")
    .replace(/^\./, "")
    .toLowerCase();
  return IMAGE_EXTENSIONS.has(ext) ? row.ref.locator : null;
}

/** An OCR command over `rows()` (image rows only, deduplicated locators). */
export function ocrCommand(
  id: string,
  host: () => GridCommandHost,
  rows: () => GridRow[],
  emptyReason: string,
): Command {
  const locators = () =>
    new Set(
      rows()
        .map(ocrLocatorOf)
        .filter((l): l is string => l !== null),
    );
  return {
    id,
    label: "선택 행 OCR 실행",
    group: "grid",
    icon: "image",
    disabledReason: (ctx) => {
      const h = host();
      if (!h.runId) return "열린 케이스가 없습니다.";
      if (h.collection.id !== "files" && h.collection.id !== "artifacts") return OCR_COLLECTION_REASON;
      if (rows().length === 0) return emptyReason;
      const images = locators();
      if (images.size === 0) return OCR_NO_IMAGE_REASON;
      if (images.size > OCR_MAX_IMAGES) return OCR_TOO_MANY_REASON;
      return runDisabledReason("ocr-batch", { runId: ctx.runId ?? h.runId });
    },
    run: () => {
      const images = [...locators()];
      if (images.length)
        useAnalysisStore.getState().openDialog({ kind: "ocr-batch", preset: { locators: images } });
    },
  };
}

/**
 * The row menu's "선택 행 OCR 실행" (grid-local): the right-clicked row, or every ticked row when
 * the right-clicked row is one of them; right-clicking an unticked row never runs OCR on earlier
 * ticks (review #99 P2). The rule is spelled out here (not shared with the review items) because
 * the review items' own targeting is being reworked separately (#106 reviewScope).
 */
export function buildRowOcrCommand(hostRef: { current: GridCommandHost }): Command {
  const host = () => hostRef.current;
  return ocrCommand(
    ROW_OCR_COMMAND,
    host,
    () => {
      const h = host();
      const row = h.getFocusedRow();
      if (!row) return [];
      const ticked = h.getSelectedRows();
      return ticked.some((r) => r.rowKey === row.rowKey) ? ticked : [row];
    },
    NO_ROW,
  );
}
