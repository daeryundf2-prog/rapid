import { formatBytes, str } from "../common";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr, num } from "./values";

/** Desktop messenger and Phone Link rows. */
export function messengerSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  // 데스크톱 메신저 — windows/messenger.py L900-925(메시지)·L972-979(연락처)·L1820(앱 인벤토리):
  // 본문 키가 message_text_preview 라 아래 generic 의 message 에 걸리지 않아 .db 이름만 보였다.
  if (type.startsWith("chat-")) {
    const app = firstStr(details, ["app_label_ko", "service", "app"]) ?? "";
    if (type === "chat-message") {
      const text = firstStr(details, ["message_text_preview", "message_text"]);
      const who = dot(
        str(details.sender),
        firstStr(details, ["conversation_title", "conversation_id"]) ?? "",
      );
      return {
        title: clip(text ?? (who || name)),
        detail: dot(app, text ? who : "", str(details.attachment_name), str(details.deleted_state)),
      };
    }
    if (type === "chat-attachment") {
      return {
        title: firstStr(details, ["file_name", "attachment_name"]) ?? name,
        detail: dot(app, str(details.sender), str(details.mime_type), formatBytes(details.file_size)),
      };
    }
    if (type === "chat-contact") {
      return {
        title: firstStr(details, ["contact_name", "display_name", "contact_id"]) ?? name,
        detail: dot(app, str(details.email), str(details.phone), str(details.contact_id)),
      };
    }
    if (type === "chat-app-inventory") {
      return {
        title: dot(app, str(details.user)) || name,
        detail: dot(
          count(details.message_rows, "메시지"),
          str(details.app_version),
          str(details.encryption_state),
          str(details.reason_ko),
        ),
      };
    }
    return {
      title: clip(firstStr(details, ["reason_ko", "error"]) ?? name),
      detail: dot(app, str(details.error_type), name),
    };
  }
  // 휴대폰과 연결 — windows/phone_link.py L431-466(메시지)·L473-490(통화)·L505-517(연락처)·
  // L536-556(사진)·L574-599(기기): 기기 DB 한 개가 수천 건을 낸다.
  if (type.startsWith("phone-link-")) {
    if (type === "phone-link-message") {
      const text = firstStr(details, ["message_text_preview", "message_text"]);
      const who = firstStr(details, ["counterpart", "sender", "recipient", "conversation_title"]);
      return {
        title: clip(text ?? who ?? name),
        detail: dot(
          text ? (who ?? "") : "",
          str(details.direction_ko),
          str(details.message_kind),
          str(details.read_state),
        ),
      };
    }
    if (type === "phone-link-call") {
      const contact = str(details.contact_name);
      const seconds = num(details.duration_seconds);
      return {
        title: contact || str(details.phone_number) || name,
        detail: dot(
          str(details.call_type),
          seconds === null ? "" : `${seconds}초`,
          contact ? str(details.phone_number) : "",
        ),
      };
    }
    if (type === "phone-link-contact") {
      return {
        title: firstStr(details, ["contact_name", "display_name", "contact_id"]) ?? name,
        detail: dot(str(details.phone), str(details.email), str(details.contact_id)),
      };
    }
    if (type === "phone-link-photo") {
      return {
        title: firstStr(details, ["file_name", "media_id"]) ?? name,
        detail: dot(str(details.mime_type), formatBytes(details.file_size), str(details.media_uri)),
      };
    }
    if (type === "phone-link-device") {
      return {
        title: firstStr(details, ["device_name", "device_id"]) ?? name,
        detail: dot(
          str(details.device_model),
          count(details.message_rows, "메시지"),
          count(details.call_rows, "통화"),
          str(details.reason_ko),
        ),
      };
    }
    return {
      title: clip(firstStr(details, ["reason_ko", "error"]) ?? name),
      detail: dot(str(details.error_type), name),
    };
  }
  return undefined;
}
