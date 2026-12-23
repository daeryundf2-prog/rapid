import { str } from "../common";
import { isMailMessage, UNTITLED_MAIL } from "../mail";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr } from "./values";

export function mailSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  if (type === "cloud-message") {
    const text = firstStr(details, ["message_text_preview", "message_text"]);
    const ids = [str(details.chat_id), str(details.message_id)].filter(Boolean).join(" · ");
    const what = [str(details.service), str(details.event_type)].filter(Boolean).join(" · ");
    return {
      title: text ? clip(text) : what || ids || name,
      detail: [text ? what : "", str(details.cloud_family), text || what ? ids : ""]
        .filter(Boolean)
        .join(" · "),
    };
  }
  // --- 전용 분기가 없어, 한 원본에서 나온 행이 목록에서 전부 같은 파일 이름이던 계열 ---------
  // 아래 분기들이 읽는 키는 모두 해당 수집기 소스에서 확인한 것이다(각 주석의 파일:줄).

  // 메일 한 통 — email_pst.py L536-547 (message_records) + L844-864 (헤더 키): 제목은 subject 이고
  // generic 이 찾는 키 중 어느 것도 없어, 한 mbox 에서 나온 수천 통이 전부 폴더 파일 이름이었다.
  if (isMailMessage(type)) {
    return {
      title: clip(firstStr(details, ["subject"]) ?? UNTITLED_MAIL),
      detail: dot(
        str(details.from),
        str(details.to),
        str(details.folder),
        count(details.attachment_count, "첨부"),
      ),
    };
  }
  if (type === "email-attachment") {
    return {
      title: clip(firstStr(details, ["filename"]) ?? name),
      detail: dot(str(details.message_subject), str(details.from), str(details.to)),
    };
  }
  // 주소록 한 건 — email_pst.py L489-508 (contact_record): title 은 직함이라 generic 이 그걸
  // 제목으로 쓰고, 직함이 없으면 abook.sqlite 이름으로 떨어졌다. 사람은 이름으로 찾는다.
  if (type === "contact") {
    return {
      title: firstStr(details, ["display_name", "email", "phone"]) ?? name,
      detail: dot(str(details.organization), str(details.title), str(details.email), str(details.phone)),
    };
  }
  // 메일 클라이언트 — email_clients.py: 계정은 prefs.js 한 개에서 여러 건이 나오고(L513),
  // .oeaccount(L809)·ESE 저장소(L860)·프로필(L889)·오류(L446) 도 경로가 겹친다.
  if (type.startsWith("email-client-")) {
    const client = firstStr(details, ["mail_client_label_ko", "mail_client"]) ?? "";
    if (type === "email-client-account") {
      // account_row (L265-279): account 는 신원 메일 주소, 없으면 user@host.
      return {
        title: firstStr(details, ["account", "server_hostname", "server_name", "account_key"]) ?? name,
        detail: dot(client, str(details.server_type), str(details.server_username)),
      };
    }
    if (type === "email-client-store") {
      return {
        title: firstStr(details, ["store_name"]) ?? name,
        detail: dot(
          client,
          str(details.ese_decode_status),
          count(details.ese_table_count, "표"),
          count(details.address_candidate_count, "주소 후보"),
        ),
      };
    }
    if (type === "email-client-profile") {
      return {
        title: firstStr(details, ["profile_name"]) ?? name,
        detail: dot(
          client,
          count(details.message_rows, "메일"),
          count(details.mail_folder_count, "폴더"),
          str(details.reason_ko),
        ),
      };
    }
    return {
      title: clip(firstStr(details, ["reason_ko", "error"]) ?? name),
      detail: dot(client, str(details.error_type), name),
    };
  }
  return undefined;
}
