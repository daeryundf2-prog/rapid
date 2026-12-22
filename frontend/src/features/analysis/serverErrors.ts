import { ApiError } from "../../api/client";

/** 422 `[{loc: ["options", field], msg}]` → per-field Korean messages (shown under the field). */
export function serverFieldErrors(error: unknown): Record<string, string> {
  if (!(error instanceof ApiError) || error.status !== 422 || !Array.isArray(error.detail)) return {};
  const out: Record<string, string> = {};
  for (const item of error.detail as Array<{ loc?: unknown; msg?: unknown }>) {
    const loc = Array.isArray(item.loc) ? item.loc : [];
    const field = loc[0] === "options" ? loc[1] : loc[loc.length - 1];
    if (typeof field === "string" && typeof item.msg === "string" && !out[field]) out[field] = item.msg;
  }
  return out;
}

/** Server path labels (analysis_kinds.py resolve_*_path `label=`) → the form field they check. */
const PATH_LABEL_FIELDS: Array<[string, string]> = [
  ["추출 출력", "output_dir"],
  ["디스크 이미지", "image_path"],
  ["Volatility 출력 디렉터리", "volatility_output_dir"],
  ["스냅샷 루트", "snapshot_root"],
];

/** A 403 / 400 path refusal shown under the field it is about (plus the summary line). */
export function pathFieldErrors(error: unknown): Record<string, string> {
  if (!(error instanceof ApiError) || (error.status !== 403 && error.status !== 400)) return {};
  const message = error.message;
  for (const [label, field] of PATH_LABEL_FIELDS) {
    if (message.startsWith(label) || message.includes(`${label} 경로`)) return { [field]: message };
  }
  if (error.status === 400 && message.includes("image_path")) return { image_path: message };
  return {};
}

export function messageOf(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 422) {
      const fields = Object.values(serverFieldErrors(error));
      return fields.length ? `입력값을 확인하세요: ${fields.join(" · ")}` : "입력값을 확인하세요";
    }
    if (error.status === 403) return `허용되지 않은 경로입니다: ${error.message}`;
    if (error.status === 409) return error.message || "지금은 실행할 수 없습니다";
    return error.message;
  }
  return error instanceof Error ? error.message : "알 수 없는 오류";
}
