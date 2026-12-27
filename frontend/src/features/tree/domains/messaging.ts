import {
  DESKTOP_MESSENGER_EVIDENCE_TYPES,
  DESKTOP_MESSENGER_TYPE_LABELS,
  EMAIL_EVIDENCE_TYPES,
  EMAIL_TYPE_LABELS,
  KAKAOTALK_WINDOWS_TYPE_LABELS,
  MAIL_CLIENT_EVIDENCE_TYPES,
  MAIL_CLIENT_TYPE_LABELS,
  pickLabels,
  SEARCH_INDEX_MAIL_LABELS,
} from "./labels";
import { a, CARVED_KINDS, CARVED_LABEL, carved, type DomainDef, orderGroup } from "./targets";

export const MESSAGING_DOMAIN: DomainDef = {
  id: "messaging",
  label: "메신저·메일",
  icon: "message",
  // One group per app (카카오톡 › …, 이메일 › …, 데스크톱 메신저 › …), every level in `orderGroup`
  // order (r2 console fix m6).
  nodes: orderGroup([
    {
      id: "msg-kakao",
      label: "카카오톡(Windows)",
      target: a("kakaotalk-windows", [
        "kakaotalk-message",
        "kakaotalk-shared-picture",
        "kakaotalk-windows-user-id-candidate",
        "kakaotalk-windows-crypto-material-candidate",
        "kakaotalk-windows-app-database",
        "kakaotalk-windows-source-candidate",
      ]),
      typeLabels: pickLabels(KAKAOTALK_WINDOWS_TYPE_LABELS, Object.keys(KAKAOTALK_WINDOWS_TYPE_LABELS)),
      children: orderGroup([
        // r2 M2: decrypted chat rows (only with recovered key material) and saved / cached pictures.
        {
          id: "msg-kakao-messages",
          label: "메시지",
          target: a("kakaotalk-windows", ["kakaotalk-message"]),
          lead: true,
        },
        {
          id: "msg-kakao-pictures",
          label: "공유 사진",
          target: a("kakaotalk-windows", ["kakaotalk-shared-picture"]),
          lead: true,
        },
        {
          // The registry DeviceInfo / user-id traces (NTUSER.DAT, reg exports) the key needs.
          id: "msg-kakao-registry",
          label: "레지스트리 흔적(사용자 ID·DeviceInfo)",
          target: a("kakaotalk-windows", [
            "kakaotalk-windows-user-id-candidate",
            "kakaotalk-windows-crypto-material-candidate",
          ]),
          typeLabels: pickLabels(KAKAOTALK_WINDOWS_TYPE_LABELS, [
            "kakaotalk-windows-user-id-candidate",
            "kakaotalk-windows-crypto-material-candidate",
          ]),
        },
        {
          id: "msg-kakao-candidates",
          label: "앱 DB·원본 후보",
          target: a("kakaotalk-windows", [
            "kakaotalk-windows-app-database",
            "kakaotalk-windows-source-candidate",
          ]),
          typeLabels: pickLabels(KAKAOTALK_WINDOWS_TYPE_LABELS, [
            "kakaotalk-windows-app-database",
            "kakaotalk-windows-source-candidate",
          ]),
        },
        {
          // Per-profile decryption status ("복호 키 없음 — …" when the chat DB stays encrypted).
          id: "msg-kakao-inventory",
          label: "복호 상태",
          target: a("kakaotalk-windows", ["kakaotalk-app-inventory"]),
          detail: true,
        },
        {
          id: "msg-kakao-summary",
          label: "상관 요약",
          target: a("kakaotalk-windows", ["kakaotalk-windows-correlation-summary"]),
          detail: true,
        },
      ]),
    },
    // 카카오톡 메모리 분석에서 나오는 행. kakaotalk-memory 종류를 받는 노드가 없어
    // kakaotalk-memory-dump-skipped 가 어느 노드로도 도달되지 않았다(실제 사건 수집에서 확인).
    // 분석 제외로 판정된 덤프도 "왜 제외됐나" 가 증거라 보여야 한다.
    { id: "msg-kakao-memory", label: "카카오톡 메모리 분석", target: a("kakaotalk-memory") },
    { id: "msg-kakao-mac", label: "카카오톡(macOS)", target: a("kakaotalk-macos") },
    { id: "msg-eml-carved", label: `이메일(EML) ${CARVED_LABEL}`, target: carved([...CARVED_KINDS.email]) },
    // windows-messenger (plan r2-communication §3.1 M1): Teams·Slack·Discord·Telegram·WhatsApp·Skype·
    // LINE·WeChat·Zoom desktop apps. 앱별 보기 lists one server-filtered node per app (`service=`).
    {
      id: "msg-desktop",
      label: "데스크톱 메신저(Windows)",
      target: a("windows-messenger", DESKTOP_MESSENGER_EVIDENCE_TYPES),
      typeLabels: DESKTOP_MESSENGER_TYPE_LABELS,
      children: orderGroup([
        {
          id: "msg-desktop-messages",
          label: "대화(메시지)",
          target: a("windows-messenger", ["chat-message"]),
          lead: true,
        },
        {
          id: "msg-desktop-apps",
          label: "앱 목록",
          target: a("windows-messenger", ["chat-app-inventory"]),
          detail: true,
        },
        { id: "msg-desktop-contacts", label: "연락처", target: a("windows-messenger", ["chat-contact"]) },
        {
          id: "msg-desktop-errors",
          label: "처리 오류",
          target: a("windows-messenger", ["chat-parse-error"]),
          detail: true,
        },
        {
          id: "msg-desktop-attachments",
          label: "첨부 파일",
          target: a("windows-messenger", ["chat-attachment"]),
        },
        {
          id: "msg-desktop-unlinked",
          label: "연결되지 않은 행",
          target: a("windows-messenger", ["chat-unlinked-row"]),
        },
        {
          id: "msg-desktop-by-app",
          label: "앱별 보기",
          target: a("windows-messenger", DESKTOP_MESSENGER_EVIDENCE_TYPES),
          typeLabels: pickLabels(DESKTOP_MESSENGER_TYPE_LABELS, DESKTOP_MESSENGER_EVIDENCE_TYPES),
          fieldChildren: { field: "service", types: DESKTOP_MESSENGER_EVIDENCE_TYPES },
        },
      ]),
    },
    {
      id: "msg-mobile",
      label: "모바일 메시지",
      target: a("mobile-export", ["mobile-message", "mobile-chat-database"]),
      typeLabels: {
        "mobile-message": "모바일 메시지",
        "mobile-chat-database": "모바일 대화 DB",
      },
    },
    // r2 M2: Outlook PST/OST rows (pffexport/readpst, opt-in), .eml/.msg and ICS calendars.
    {
      id: "msg-email",
      label: "이메일",
      target: a("email", EMAIL_EVIDENCE_TYPES),
      // Every email type (the detail ones too): the 유형 filter and chips read them.
      typeLabels: EMAIL_TYPE_LABELS,
      children: orderGroup([
        {
          id: "msg-email-messages",
          label: "메일",
          target: a("email", ["email-message"]),
          lead: true,
        },
        {
          // Takeout / M365 exports: the cloud-export kind's mail rows (primary: 클라우드 › 내보내기).
          id: "msg-email-cloud",
          label: "메일(클라우드 내보내기)",
          target: a("cloud-export", ["cloud-mail"]),
          crossRef: true,
        },
        {
          id: "msg-email-attachments",
          label: "메일 첨부",
          target: a("email", ["email-attachment"]),
        },
        { id: "msg-contacts", label: "메일 연락처(Outlook)", target: a("email", ["contact"]) },
        { id: "msg-calendar", label: "일정(Outlook·ICS)", target: a("email", ["calendar-event"]) },
        {
          // WHY: the item itself could not be read; the folder's table is the evidence that still names it.
          id: "msg-email-listed-only",
          label: "폴더 목록에만 남은 항목(PST/OST)",
          target: a("email", ["outlook-contents-table-entry"]),
        },
        {
          id: "msg-email-containers",
          label: "메일 컨테이너(PST/OST)",
          target: a("email", ["email-container-inventory"]),
          detail: true,
        },
        {
          // Bounded string inventory of a PST/OST (no record structure): a detail node.
          id: "msg-email-mailbox",
          label: "메일함 문자열(PST/OST)",
          target: a("email", ["email-mailbox"]),
          detail: true,
        },
      ]),
    },
    // WHY: a search-index row is a copy that can outlive the mailbox item; its provenance needs a node of its own.
    {
      id: "msg-search-index-mail",
      label: "이메일 사본(Windows 검색 색인)",
      target: a("windows-search-index", ["email-message", "email-attachment"]),
      typeLabels: SEARCH_INDEX_MAIL_LABELS,
      children: orderGroup([
        {
          id: "msg-search-index-messages",
          label: "메일(메시지)",
          target: a("windows-search-index", ["email-message"]),
          lead: true,
        },
        {
          id: "msg-search-index-attachments",
          label: "메일 첨부(이름·정보만)",
          target: a("windows-search-index", ["email-attachment"]),
        },
      ]),
    },
    // R5 L1: desktop mail clients (email-clients kind) and the Phone Link SMS rows (primary: 모바일).
    {
      id: "msg-mail-clients",
      // Sorts after 이메일 (its group names the shared email-message / contact / … types first).
      label: "이메일 클라이언트(Thunderbird·Windows 메일)",
      target: a("email-clients", MAIL_CLIENT_EVIDENCE_TYPES),
      typeLabels: MAIL_CLIENT_TYPE_LABELS,
      children: orderGroup([
        {
          id: "msg-mail-clients-messages",
          label: "메일",
          target: a("email-clients", ["email-message"]),
          lead: true,
        },
        {
          id: "msg-mail-clients-attachments",
          label: "메일 첨부",
          target: a("email-clients", ["email-attachment"]),
        },
        {
          id: "msg-mail-clients-contacts",
          label: "연락처(주소록)",
          target: a("email-clients", ["contact"]),
        },
        { id: "msg-mail-clients-calendar", label: "일정", target: a("email-clients", ["calendar-event"]) },
        {
          id: "msg-mail-clients-accounts",
          label: "계정·서버",
          target: a("email-clients", ["email-client-account"]),
        },
        {
          id: "msg-mail-clients-profiles",
          label: "프로필·자격 증명 저장소(존재만)",
          target: a("email-clients", ["email-client-profile"]),
          detail: true,
        },
        {
          id: "msg-mail-clients-stores",
          label: "메일 저장소(ESE) 후보",
          target: a("email-clients", ["email-client-store"]),
          detail: true,
        },
        {
          id: "msg-mail-clients-errors",
          label: "처리 오류",
          target: a("email-clients", ["email-client-parse-error"]),
          detail: true,
        },
      ]),
    },
    {
      id: "msg-phone-link",
      label: "휴대폰과 연결 문자(Phone Link)",
      target: a("windows-phone-link", ["phone-link-message"]),
    },
  ]),
};
