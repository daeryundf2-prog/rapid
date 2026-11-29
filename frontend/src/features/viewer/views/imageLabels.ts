import type { VisualClassification } from "../../../api/viewer";

/**
 * Readings of the image parser's derived hints (메이린 adversarial review 2026-11-29): the stored
 * values stay as they are; these only say what they mean, so a queued OCR does not read as "no
 * text", a 0.45 rule guess does not read as a fact, and an equal pHash does not read as a duplicate.
 */

/** ocr_plan.status at parse time: no sidecar next to the image (a later OCR batch never updates it). */
export const OCR_NOT_RUN = "queued-not-run";

/**
 * The OCR-panel line when there is no text: a 처리-stage OCR batch that ran and found nothing (its
 * stored row, `source: "analysis"`) wins over the parse-time plan; "미실행" only when neither ran.
 */
export function ocrEmptyNote(
  status: string | undefined,
  sidecar: { source?: string; analysis_id?: string } | undefined,
): string | null {
  if (sidecar?.source === "analysis") {
    const id = (sidecar.analysis_id ?? "").slice(0, 8);
    return `OCR 실행됨 — 텍스트를 찾지 못했습니다${id ? ` (분석 ${id})` : ""}.`;
  }
  if (status !== OCR_NOT_RUN) return null;
  return "OCR 미실행 — 이 이미지는 아직 OCR을 돌리지 않았습니다. 텍스트가 없다는 뜻이 아닙니다.";
}

/** Below this confidence a classification reads "… 추정" (every current rule label is a hint). */
export const CLASSIFICATION_CONFIDENT = 0.8;

const CLASSIFICATION_KINDS: Record<string, string> = {
  "photo-or-image-candidate": "사진·일반 이미지",
  "screenshot-candidate": "스크린샷",
  "document-scan-candidate": "문서 스캔",
};

/** "사진·일반 이미지 추정 (신뢰도 0.45, 크기·채널 규칙)" — null without a label. */
export function classificationText(value: VisualClassification | undefined): string | null {
  if (!value?.label) return null;
  const kind = CLASSIFICATION_KINDS[value.label] ?? value.label;
  const confidence = typeof value.confidence === "number" ? value.confidence : null;
  const sure = confidence !== null && confidence >= CLASSIFICATION_CONFIDENT;
  const parts = [confidence === null ? "신뢰도 없음" : `신뢰도 ${confidence.toFixed(2)}`];
  if (value.method === "dimension-channel-rule") parts.push("크기·채널 규칙");
  return `${kind}${sure ? "" : " 추정"} (${parts.join(", ")})`;
}

const SAME_HASH = "같은 해시(동일 내용)";
const PHASH_ONLY = "유사(검증 필요)";

/** similar-media `similarity`: a pHash match is never a duplicate unless the file hashes agree. */
export const SIMILARITY_LABELS: Record<string, string> = {
  "same-hash": SAME_HASH,
  // The 2×2 colour check cannot tell two pages of one template apart: still 검증 필요.
  "phash-and-color": "유사(pHash·색 분포 일치 — 검증 필요)",
  "phash-color-differs": "유사(검증 필요) — 색 분포 다름",
  "phash-only": PHASH_ONLY,
};

/** Reading of one similar-media item; a server without `similarity` (older) reads pHash-only. */
export function similarityLabel(similarity: string | undefined, sameHash: boolean): string {
  if (sameHash) return SAME_HASH;
  return SIMILARITY_LABELS[similarity ?? ""] ?? PHASH_ONLY;
}
