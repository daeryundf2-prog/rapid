type Fields = Record<string, unknown>;

/** WHY: evidence: what is left of a recycled item, or why there is nothing to open. */
export type RecycledBody =
  | { open: "file"; path: string; caution: string }
  | { open: "folder"; caution: string; unsure?: boolean }
  | { open: null; reason: string };

const NOTHING_LEFT = "지워진 파일의 내용($R)을 증거에서 찾지 못했습니다. 삭제 기록만 남아 있습니다.";
const UNREAD_RECORD = "삭제 기록이 깨져 있어 이 내용이 무슨 파일이었는지, 온전한지 확인하지 못했습니다.";
const OLD_RUN = "예전 버전으로 처리한 사건이라 남은 내용($R)이 온전한지 확인하지 않았습니다.";

const CAUTIONS: Readonly<Record<string, string>> = {
  present: "",
  "partly-reused": "저장 자리 일부를 지금 다른 파일이 쓰고 있어, 그 부분은 원래 내용이 아닙니다.",
  unconfirmed: "지워진 뒤 복구한 파일이라 원래 내용 그대로인지 확인하지 못했습니다.",
};

const REASONS: Readonly<Record<string, string>> = {
  missing: NOTHING_LEFT,
  empty: "지워진 파일의 자리($R)는 있지만 비어 있어 볼 내용이 없습니다.",
  "zero-filled": "지워진 파일의 내용($R)이 전부 0이라 볼 내용이 없습니다.",
  "size-mismatch":
    "남은 파일($R)의 크기가 삭제 기록과 달라 짝이 맞지 않습니다. 이 파일의 내용이라고 할 수 없습니다.",
  reused: "저장 자리를 지금 다른 파일이 쓰고 있어 남은 바이트($R)는 이 파일의 내용이 아닙니다.",
  "incomplete-copy": "이미지에서 이 파일($R)을 끝까지 꺼내지 못했습니다. 원본 이미지에서 확인하세요.",
  unreadable: "남은 파일($R)을 읽지 못했습니다.",
  unlisted: "휴지통 폴더의 목록을 끝까지 읽지 못해 남은 내용($R)이 있는지 알 수 없습니다.",
  ambiguous: "이름이 같은 휴지통 파일($R)이 여럿이라 어느 것이 이 기록의 내용인지 정할 수 없습니다.",
};

const text = (value: unknown) => (typeof value === "string" ? value : "");

export function recycledBody(details: Fields): RecycledBody {
  const path = text(details.paired_payload_path);
  const status = text(details.recycle_body_status);
  const unread = "metadata_status" in details && details.metadata_status !== "parsed";
  const damaged = unread ? UNREAD_RECORD : "";
  if (!status) {
    // WHY: schema: runs of 0.2.0 name the $R of a file only, and say nothing of its state or of folders.
    return path
      ? { open: "file", path, caution: OLD_RUN }
      : { open: "folder", caution: OLD_RUN, unsure: true };
  }
  if (status === "folder-files" || (path && details.paired_payload_kind === "directory")) {
    return { open: "folder", caution: damaged };
  }
  const caution = CAUTIONS[status];
  if (caution === undefined || !path) {
    return {
      open: null,
      reason: REASONS[status] ?? `남은 내용($R)의 상태를 확인하지 못했습니다(${status}).`,
    };
  }
  return { open: "file", path, caution: [damaged, caution].filter(Boolean).join(" ") };
}

const CONTENT_NOTES: Readonly<Record<string, string>> = {
  reused: "저장 자리를 다른 파일이 씀(원래 내용 아님)",
  "partly-reused": "일부를 다른 파일이 씀(그 부분은 원래 내용 아님)",
  unknown: "원래 내용인지 확인하지 못함",
  "incomplete-copy": "이미지에서 끝까지 꺼내지 못함",
};

/** WHY: evidence: what the server's word on the content of a deleted file means; empty when there is no doubt. */
export function contentNote(content: string | undefined): string {
  return CONTENT_NOTES[content ?? ""] ?? "";
}
