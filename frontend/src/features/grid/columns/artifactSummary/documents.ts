import { formatBytes, str } from "../common";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr } from "./values";

/** Notes, local LLM / desktop AI, document locks and archives. */
export function documentSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  // 문서·메모·로컬 LLM — generic.py L1963-1995(스티커 메모)·L1997-2033(복구 후보)·
  // L2308-2330 / L2410-2430(로컬 LLM 프롬프트)·L2562-2590(데스크톱 AI 대화)·L1760-1795(문서 잠금):
  // plum.sqlite 한 개가 메모 수백 건, 대화 DB 한 개가 메시지 수백 건을 낸다.
  if (type.startsWith("sticky-note")) {
    if (type === "sticky-note-db-unreadable") {
      return { title: clip(str(details.error) || name), detail: dot(str(details.coverage_status), name) };
    }
    return {
      title: clip(str(details.text_preview) || name),
      detail: dot(
        str(details.account_hint),
        details.is_deleted === true ? "앱에서 삭제됨" : "",
        type === "sticky-note-recovery-candidate" ? "복구 후보" : "",
        firstStr(details, ["recovery_reason", "source_table"]) ?? "",
      ),
    };
  }
  if (type === "local-llm-prompt-candidate" || type === "desktop-ai-conversation-candidate") {
    return {
      title: clip(str(details.content_preview) || name),
      detail: dot(
        str(details.product_hint),
        str(details.direction),
        str(details.role_hint),
        str(details.conversation_id_hint),
      ),
    };
  }
  if (type === "local-llm-artifact" || type === "desktop-ai-app-artifact") {
    return {
      title: name,
      detail: dot(str(details.product_hint), str(details.artifact_role), formatBytes(details.source_size)),
    };
  }
  if (type === "document-lock-owner") {
    // document_lock_owner_record L1760-1795: ~$ 파일 이름은 앞 두 글자가 잘려 있어 힌트를 쓴다.
    return {
      title: firstStr(details, ["locked_document_name_hint"]) ?? name,
      detail: dot(str(details.lock_owner), str(details.lock_owner_host), str(details.lock_format)),
    };
  }
  if (type === "archive-file-inventory") {
    return {
      title: name,
      detail: dot(
        str(details.archive_format),
        count(details.entry_count, "항목"),
        count(details.encrypted_entry_count, "암호화"),
        formatBytes(details.source_size),
      ),
    };
  }
  return undefined;
}
