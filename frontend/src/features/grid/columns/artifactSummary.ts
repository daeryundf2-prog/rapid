import { artifactTypeLabel } from "../../filters/typeLabels";
import { baseName, formatBytes, isRecord, str, strOrNull } from "./common";

export interface ArtifactSummary {
  /** The record's own one-line summary (never just the artifact type). */
  title: string;
  /** Second line: message preview / secondary detail. */
  detail: string;
  eventId?: string;
  channel?: string;
}

export interface RecordHighlight {
  offset?: number;
  length?: number;
  table?: string;
  rowid?: number;
  message?: { index: number; subject?: string; messageId?: string };
}

/** Mail containers whose collector numbers messages from 0 (`source_index`, artifacts/email.py). */
const MAIL_FORMATS: Record<string, true> = { mbox: true, eml: true, emlx: true, maildir: true };

type Details = Record<string, unknown>;

function clip(text: string, max = 120): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

function firstStr(details: Details, keys: string[]): string | null {
  for (const key of keys) {
    const value = strOrNull(details[key]);
    if (value) return value;
  }
  return null;
}

/** The first usable entry of the first non-empty list among `keys` (carved candidates come in lists). */
function firstInList(details: Details, keys: string[]): string | null {
  for (const key of keys) {
    const value = details[key];
    if (!Array.isArray(value)) continue;
    for (const item of value) {
      const text = strOrNull(item);
      if (text) return text;
    }
  }
  return null;
}

function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function eventChannel(details: Details): string {
  const tags = Array.isArray(details.event_tags) ? details.event_tags.map(str) : [];
  const tag = tags.find((t) => t.startsWith("channel:"));
  if (tag) return tag.slice("channel:".length);
  const fromMessage = /channel=([^|]+?)\s*(?:\||$)/.exec(str(details.event_message));
  return fromMessage?.[1]?.trim() ?? "";
}

// WHY: native_evtx_message_preview writes these tool prefixes (not evidence) in this order from indicators.
const PREVIEW_LABELS = [
  ["provider", "provider_name"],
  ["channel", "channel"],
  ["computer", "computer"],
  ["command", "command_line"],
  ["process", "process_name"],
  ["source_ip", "source_ip"],
  ["user", "user_name"],
] as const;

// WHY: summaries abbreviate this legacy header; the message column keeps the source record (provenance).
const LEGACY_PREVIEW_HEADER =
  /^provider=[^|]* \| channel=[^|]* \| (?:computer=[^|]* \| )?(?:command=[^|]* \| )?(?:process=[^|]* \| )?(?:source_ip=[^|]* \| )?(?:user=[^|]* \| )?/;

export function eventMessage(details: Details, view: "message" | "summary"): string {
  const rendered = firstStr(details, ["message", "rendered_message"]);
  if (rendered) return rendered;

  const raw = str(details.event_message);
  const source = isRecord(details.message_rendering) ? details.message_rendering.message_source : null;
  if (details.evtx_binxml_status === "decoded" || (source && source !== "binxml-rendered-preview")) {
    return raw;
  }
  if (source === "binxml-rendered-preview" || details.parser === "windows-eventlog-evtx-native") {
    const indicators = isRecord(details.native_indicators) ? details.native_indicators : details;
    let body = raw;
    for (const [label, key] of PREVIEW_LABELS) {
      const value = strOrNull(indicators[key]);
      const prefix = `${label}=${value} | `;
      if (value && body.startsWith(prefix)) body = body.slice(prefix.length);
    }
    return body;
  }
  if (view === "summary" && !details.parser && !details.source_format) {
    return raw.replace(LEGACY_PREVIEW_HEADER, "");
  }
  return raw;
}

/**
 * Registry cell kind label. The hive parser writes 0 / "nk" / "key" / "key-node" for key cells and
 * 1 / "vk" / "value" / "value-node" for value cells; anything else is 기타.
 */
export function registryCellKindLabel(value: unknown): string {
  if (value === undefined || value === null || value === "") return "";
  const v = String(value).toLowerCase();
  if (v === "0" || v === "nk" || v === "key" || v === "key-node") return "키";
  if (v === "1" || v === "vk" || v === "value" || v === "value-node") return "값";
  return "기타";
}

/** Korean reading of a coding-agent turn's `role` (the roles the agent parsers write). */
export const AGENT_ROLE_KO: Readonly<Record<string, string>> = {
  user: "사용자",
  human: "사용자",
  assistant: "에이전트",
  model: "에이전트",
  developer: "개발자 지시",
  system: "시스템",
  tool: "도구",
  toolresult: "도구 결과",
};

/**
 * Coding-agent transcript row (agent-message · agent-tool-call · agent-tool-result · agent-parse-note
 * …): the examiner asks which prompt produced which answer, so the title is the turn's own text —
 * never the JSONL file name — and the detail says who wrote it, with which model and tool.
 */
function agentSummary(details: Details, name: string): ArtifactSummary {
  const text = firstStr(details, ["text"]);
  const toolName = str(details.tool_name);
  const command = firstStr(details, ["command_line"]);
  const role = str(details.role);
  const called = toolName ? [toolName, command].filter(Boolean).join(" ") : command;
  const title =
    text ?? called ?? firstStr(details, ["summary", "title", "name", "reason", "event_type"]) ?? name;
  return {
    title: clip(title),
    // The tool name is already in the title when the row has no text of its own.
    detail: [AGENT_ROLE_KO[role.toLowerCase()] ?? role, str(details.model), text ? toolName : ""]
      .filter(Boolean)
      .join(" · "),
  };
}

/** `a · b · c` of the non-empty parts — the detail line of most branches below. */
function dot(...parts: (string | null | undefined)[]): string {
  return parts.filter(Boolean).join(" · ");
}

/** `N건`-style count of a numeric details key; "" when the key is absent. */
function count(value: unknown, unit: string): string {
  return typeof value === "number" && Number.isFinite(value) ? `${unit} ${value}건` : "";
}

/** Summarise one artifact row by artifact_type; defaults to the path basename. */
export function summarizeArtifact(
  artifactType: string | null,
  details: Details,
  path: string | null,
): ArtifactSummary {
  const type = artifactType ?? "";
  const name = baseName(path);
  if (type === "eventlog-event") {
    const eventId = str(details.event_id);
    const channel = eventChannel(details);
    const provider = str(details.provider_name);
    const title = [eventId, channel, provider].filter(Boolean).join(" ") || name;
    return { title, detail: clip(eventMessage(details, "summary")), eventId, channel };
  }
  if (type.startsWith("agent-")) return agentSummary(details, name);
  if (type === "prefetch-file") {
    const exe =
      firstStr(details, ["executable_hint", "header_executable_name", "filename_executable_hint"]) ?? name;
    const runs = num(details.run_count);
    const last = firstStr(details, ["last_run_at"]) ?? "";
    return {
      title: exe,
      detail: [runs !== null ? `실행 ${runs}회` : "", last ? `최근 ${last}` : ""].filter(Boolean).join(" · "),
    };
  }
  if (type === "prefetch-reference") {
    return {
      title: firstStr(details, ["referenced_file_name", "referenced_path"]) ?? name,
      detail: str(details.referenced_path),
    };
  }
  if (type === "registry-hive-cell") {
    const cellName = firstStr(details, ["name", "value_name"]);
    const cellKind = registryCellKindLabel(details.cell_kind);
    return {
      title: [cellName, cellKind].filter(Boolean).join(" · ") || firstStr(details, ["hive_name"]) || name,
      detail: str(details.hive_name),
    };
  }
  if (type === "wer-report") {
    const app = firstStr(details, ["application_name", "application_path"]);
    const fault = str(details.fault_module_name);
    return {
      title: [app ? baseName(app) || app : null, fault].filter(Boolean).join(" · ") || name,
      detail: str(details.report_id),
    };
  }
  if (type.startsWith("windows-sam-")) {
    const account = firstStr(details, ["user_name_candidate", "group_name_candidate", "user_name"]);
    const rid = firstStr(details, ["rid_decimal", "alias_rid_decimal"]);
    return {
      title: account ?? (rid ? `RID ${rid}` : name),
      detail: [rid ? `RID ${rid}` : "", str(details.candidate_role)].filter(Boolean).join(" · "),
    };
  }
  if (type === "file-signature-mismatch") {
    const detected = str(details.detected_signature_kind);
    const expected = Array.isArray(details.expected_extensions)
      ? details.expected_extensions.map(str).join(", ")
      : str(details.expected_extensions);
    return {
      title: name || firstStr(details, ["file_name"]) || "",
      detail: detected || expected ? `${detected || "?"} → ${expected || "?"}` : "",
    };
  }
  if (type === "document-metadata-risk") {
    return { title: name || firstStr(details, ["file_name"]) || "", detail: str(details.document_family) };
  }
  if (type.startsWith("kakaotalk-windows-")) {
    const kind = str(details.candidate_kind);
    const value = clip(str(details.candidate_value), 80);
    return { title: kind || name, detail: value };
  }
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
  if (type === "email-message") {
    return {
      title: clip(firstStr(details, ["subject"]) ?? name),
      detail: dot(
        str(details.from),
        str(details.to),
        str(details.folder),
        count(details.attachment_count, "첨부"),
      ),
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
  // macOS 시스템 — macos.py: 격리 이벤트는 QuarantineEventsV2 하나(L299), TCC 권한은 TCC.db
  // 하나(L358)에서 전부 나온다. 받은 주소 / 권한을 요구한 앱이 행을 가른다.
  if (type === "macos-quarantine-event") {
    return {
      title: clip(firstStr(details, ["data_url", "origin_url", "source_url", "agent_name"]) ?? name),
      detail: dot(str(details.agent_name), str(details.sender_name), str(details.user)),
    };
  }
  if (type === "macos-tcc-permission") {
    // extract_tcc_rows L406-422; allowed 는 allowed_from_tcc (L439) 의 bool 또는 "".
    const client = str(details.client);
    return {
      title: dot(str(details.service), client ? baseName(client) || client : "") || name,
      detail: dot(
        details.allowed === true ? "허용" : details.allowed === false ? "거부" : "",
        str(details.auth_reason),
        client,
        str(details.owner),
      ),
    };
  }
  if (type === "macos-launch-agent") {
    // collect_launch_agent_dir L505-520: label 은 plist 의 Label(없으면 파일 stem).
    return {
      title: firstStr(details, ["label"]) ?? name,
      detail: dot(
        str(details.program),
        str(details.owner),
        details.run_at_load === true ? "부팅 시 실행" : "",
      ),
    };
  }
  if (
    type === "macos-apfs-snapshot-hint" ||
    type === "macos-unified-log-file" ||
    type === "macos-spotlight-store" ||
    type === "macos-fsevents-file"
  ) {
    // build_macos_native_record L558-580 / build_apfs_snapshot_hint L592-610: .fseventsd 와
    // 스냅샷 힌트는 폴더마다 파일 이름이 같아 증거 기준 상대 경로라야 구분된다.
    return {
      title: firstStr(details, ["source_relative_path"]) ?? name,
      detail: dot(
        details.is_directory === true ? "폴더" : str(details.source_format),
        count(details.extracted_string_count, "문자열"),
        formatBytes(details.size),
      ),
    };
  }
  // macOS 통합 로그 — unified_log.py L100-111 (_record), unified_trace.py L296-299 (행 키):
  // 한 .tracev3 가 수만 건을 낸다. 서식을 못 찾아 message 가 없는 행은 프로세스로 가른다.
  if (type === "macos-unified-log-event") {
    const message = str(details.message);
    const where = dot(str(details.process), str(details.subsystem), str(details.category));
    return {
      title: clip(message || where || str(details.event_type) || name),
      detail: message
        ? dot(where, str(details.event_type))
        : dot(str(details.message_status), str(details.event_type), str(details.log_type)),
    };
  }
  if (type === "macos-unified-log-diagnostic") {
    const offset = num(details.source_offset);
    return {
      title: firstStr(details, ["reason"]) ?? name,
      detail: dot(name, offset === null ? "" : `오프셋 ${offset}`, str(details.chunk_tag)),
    };
  }
  // P2P·토렌트 — p2p.py L334-349 (_record 공통): AC_SearchStrings.dat 한 파일의 검색어 수백 건,
  // resume.dat 한 파일의 전송 수백 건이 전부 같은 파일 이름이었다.
  if (type.startsWith("p2p-")) {
    const client = firstStr(details, ["client_label", "client"]) ?? "";
    if (type === "p2p-search-term") {
      // search_string_rows L710-733: 시각이 없고 목록 순서만 있다.
      const position = num(details.list_position);
      return {
        title: clip(str(details.term) || name),
        detail: dot(client, position === null ? "" : `목록 ${position + 1}번째`),
      };
    }
    if (type === "p2p-client-config") {
      return {
        title: dot(client, str(details.nick)) || name,
        detail: dot(str(details.incoming_dir), str(details.temp_dir), str(details.app_version)),
      };
    }
    if (type === "p2p-parse-error") {
      return {
        title: firstStr(details, ["reason", "reason_code"]) ?? name,
        detail: dot(client, name),
      };
    }
    // p2p-torrent(_info_files L294-301) · p2p-transfer(_transfer_fields L419-434) 는 name,
    // p2p-shared-file(_ed2k_fields L574-580) 은 file_name 을 쓴다.
    const what = firstStr(details, ["name", "file_name"]);
    return {
      title: clip(what ?? firstStr(details, ["info_hash", "ed2k_hash"]) ?? name),
      detail: dot(
        client,
        str(details.state),
        str(details.save_path),
        formatBytes(details.total_size ?? details.file_size),
      ),
    };
  }
  // 원격 접속 — windows/remote_access.py: 한 .reg 내보내기(L112-130)에서 접속 대상 수십 건이
  // 나오고, .rdp(L66-79) 도 파일 이름이 Default.rdp 로 같다.
  if (type === "rdp-destination" || type === "rdp-config") {
    return {
      title: firstStr(details, ["destination"]) ?? name,
      detail: dot(
        str(details.username_hint),
        str(details.gateway_hostname),
        str(details.user),
        type === "rdp-destination" ? name : "",
      ),
    };
  }
  if (type === "rdp-cache-file") {
    return {
      title: firstStr(details, ["entry_name"]) ?? name,
      detail: dot(
        str(details.user),
        count(details.thumbnail_candidate_count, "이미지 후보"),
        formatBytes(details.size),
      ),
    };
  }
  if (type === "third-party-remote-control-artifact") {
    // L150-170 공통 details + L175-250 역할별: product 는 AnyDesk·TeamViewer… 제품 키.
    const sessions = Array.isArray(details.session_candidates) ? details.session_candidates.length : 0;
    return {
      title: dot(str(details.product), name) || name,
      detail: dot(
        str(details.artifact_role),
        sessions ? `세션 후보 ${sessions}건` : "",
        firstStr(details, ["target_path", "executable_name"]) ?? "",
      ),
    };
  }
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
  // 클라우드 동기화 — cloud_sync.py L941-977(공통 record)·L1214-1232(OneDrive 파일)·
  // L1349-1370(ODL 이벤트)·L1194-1202(계정)·L1877-1917(인벤토리): 동기화 DB 한 개가 수만 건.
  if (type.startsWith("cloud-sync-")) {
    const client = firstStr(details, ["client_label", "client"]) ?? "";
    if (type === "cloud-sync-file" || type === "cloud-sync-event") {
      const item = firstStr(details, ["item_path", "file_name"]);
      return {
        title: clip(item ?? (str(details.operation_label) || name)),
        detail: dot(
          client,
          item ? str(details.operation_label) : "",
          str(details.actor),
          str(details.sync_state),
          formatBytes(details.size),
        ),
      };
    }
    if (type === "cloud-sync-account") {
      return {
        title: firstStr(details, ["actor", "account", "account_id", "tenant"]) ?? name,
        detail: dot(client, str(details.sync_root), str(details.site_url), str(details.user_profile)),
      };
    }
    return {
      title: dot(client, str(details.user_profile)) || name,
      detail: dot(
        str(details.inventory_status),
        count(details.file_count, "파일"),
        str(details.inventory_reason),
      ),
    };
  }
  // Android — android.py L155-170(APK)·L455-470(앱 데이터 파일): 항목 열이 APK 파일 이름이라
  // 어느 앱인지 보이지 않았다. package 는 AndroidManifest 의 package 속성(parse_manifest L312).
  if (type === "android-apk" || type === "android-app-data") {
    const pkg = firstStr(details, ["package"]);
    const file = firstStr(details, ["entry_name"]) ?? name;
    if (type === "android-app-data") {
      return {
        title: pkg ? `${pkg} · ${name}` : name,
        detail: dot(str(details.data_category), str(details.source_format), formatBytes(details.source_size)),
      };
    }
    const flags = Array.isArray(details.risk_flags) ? details.risk_flags.length : 0;
    return {
      title: pkg ?? file,
      detail: dot(
        pkg ? file : "",
        str(details.manifest_format),
        flags ? `위험 표시 ${flags}건` : "",
        formatBytes(details.source_size),
      ),
    };
  }
  // 카카오톡 (macOS) — kakaotalk_macos.py L265-316(DB 행)·L1010-1073(요약): 컨테이너마다
  // 파일 이름이 KakaoTalk.db 로 같아 어느 DB 인지 구분할 수 없었다.
  if (type === "kakaotalk-macos-database") {
    const access = isRecord(details.sqlite_access) ? str(details.sqlite_access.open_status) : "";
    return {
      title: firstStr(details, ["source_relative_path"]) ?? name,
      detail: dot(str(details.database_role), access, formatBytes(details.source_size)),
    };
  }
  if (type === "kakaotalk-macos-summary") {
    return {
      title: name,
      detail: dot(
        count(details.database_count, "DB"),
        count(details.message_database_candidate_count, "메시지 DB 후보"),
        count(details.encrypted_or_custom_store_count, "암호화·비표준"),
      ),
    };
  }
  // 메모리 — memory.py L165-190(Volatility 출력 한 행)·L331-340(플러그인별 artifact_type):
  // pslist.json 한 파일이 프로세스 수백 건을 내는데 전부 그 파일 이름만 보였다.
  if (
    type === "memory-process" ||
    type === "memory-cmdline" ||
    type === "memory-network" ||
    type === "memory-malfind" ||
    type === "memory-artifact"
  ) {
    // normalize_row L345-375: process_name · pid · command_line · local/foreign_address · offset.
    const pid = str(details.pid);
    const who = dot(str(details.process_name), pid ? `PID ${pid}` : "");
    if (type === "memory-network") {
      const ends = [str(details.local_address), str(details.foreign_address)].filter(Boolean);
      return {
        title: ends.join(" → ") || who || name,
        detail: dot(str(details.state), who, str(details.source_plugin)),
      };
    }
    if (type === "memory-cmdline") {
      return {
        title: clip(str(details.command_line) || who || name),
        detail: dot(who, str(details.source_plugin)),
      };
    }
    const offset = str(details.offset);
    return {
      title: who || name,
      detail: dot(
        clip(str(details.command_line), 80),
        offset ? `오프셋 ${offset}` : "",
        str(details.source_plugin),
      ),
    };
  }
  if (
    type === "memory-dump-indicators" ||
    type === "crash-dump-indicators" ||
    type === "disk-memory-file-indicators"
  ) {
    // collect_memory_dump_indicators L209-240: 덤프 파일마다 한 행 — 부제가 종류·크기·지표 수.
    return {
      title: name,
      detail: dot(
        str(details.memory_file_kind),
        formatBytes(details.source_size),
        Array.isArray(details.indicator_pivots) ? `지표 ${details.indicator_pivots.length}건` : "",
        str(details.triage_recommendation),
      ),
    };
  }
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
  if (type === "registry-taskband-pin" || type === "execution-feature-usage") {
    return {
      title: firstStr(details, ["application", "target_path", "value_name"]) ?? name,
      detail: firstStr(details, ["feature_label", "value_name"]) ?? "",
    };
  }
  if (type === "recent-apps-entry") {
    const exe = firstStr(details, ["executable_path", "app_id"]);
    const count = num(details.launch_count);
    return {
      title: exe ? baseName(exe) || exe : name,
      detail: [exe, count !== null ? `${count}회` : ""].filter(Boolean).join(" · "),
    };
  }
  if (type === "recent-apps-item") {
    const path = firstStr(details, ["item_path", "display_name"]);
    return {
      title: path ? baseName(path) || path : name,
      detail: [path, str(details.application)].filter(Boolean).join(" · "),
    };
  }
  if (type.startsWith("superfetch-")) {
    const candidate = strOrNull(details.path_candidate);
    if (candidate) return { title: baseName(candidate) || candidate, detail: candidate };
    return {
      title: firstStr(details, ["entry_name"]) ?? name,
      detail: [str(details.container_format), str(details.decompression_status)].filter(Boolean).join(" · "),
    };
  }
  if (["linux-utmp", "linux-wtmp", "linux-btmp", "linux-lastlog"].includes(type)) {
    const uid = strOrNull(details.uid);
    return {
      title: strOrNull(details.user) ?? (uid ? `UID ${uid}` : (strOrNull(details.type_name) ?? name)),
      detail: [str(details.tty), str(details.host)].filter(Boolean).join(" · "),
    };
  }
  if (type.startsWith("registry-")) {
    const key = firstStr(details, ["key_path", "source_key_path"]);
    const value = firstStr(details, ["name", "value_name"]);
    const title = [key, value].filter(Boolean).join(" \\ ") || firstStr(details, ["hive_name"]) || name;
    return { title, detail: [str(details.value_type), str(details.hive_name)].filter(Boolean).join(" · ") };
  }
  if (type.startsWith("shellbag")) {
    const paths = details.shellbag_path_candidates;
    const first = Array.isArray(paths) ? strOrNull(paths[0]) : null;
    return {
      title: first ?? firstStr(details, ["source_key_path"]) ?? name,
      detail: str(details.source_key_path),
    };
  }
  if (type === "recent-shortcut" || type.startsWith("jumplist")) {
    return {
      title: firstStr(details, ["target_path", "entry_hint", "entry_name"]) ?? name,
      detail: str(details.entry_name),
    };
  }
  if (type.startsWith("media-")) {
    const w = num(details.width);
    const h = num(details.height);
    return {
      title: firstStr(details, ["entry_name"]) ?? name,
      detail: w !== null && h !== null ? `${w}×${h}` : str(details.source_format),
    };
  }
  if (type.startsWith("file-") || type.includes("usn") || type.includes("mft")) {
    const reason = firstStr(details, ["reason", "usn_reason", "reason_flags"]) ?? "";
    const flags = Array.isArray(details.risk_flags) ? details.risk_flags.map(str).join(", ") : "";
    return { title: firstStr(details, ["file_name", "name"]) ?? name, detail: reason || flags };
  }
  // Linux rows: one file yields thousands of them (.bash_history, auth.log, audit.log), so the
  // title has to be the line itself. The generic branch below finds none of these keys and falls
  // back to the path basename, which made every row in the 항목 column read `.bash_history`.
  if (type === "linux-shell-history") {
    return {
      title: clip(str(details.command) || name),
      detail: [str(details.user), str(details.shell_history)].filter(Boolean).join(" · "),
    };
  }
  if (type === "linux-auth-log-event" || type === "linux-auditd-event") {
    const what = firstStr(details, ["message", "event_type", "type", "key", "comm", "exe", "raw_preview"]);
    return {
      title: clip(what ?? name),
      detail: [str(details.process_hint), str(details.exe), str(details.uid)].filter(Boolean).join(" · "),
    };
  }
  if (type === "linux-cron-entry") {
    // `owner` is the crontab file name (/etc/cron.d/backup → "backup"); `user` is the run-as field
    // of /etc/crontab and /etc/cron.d/*. Only spool crontabs (no user field) are named after the user.
    return {
      title: clip(str(details.command) || name),
      detail: [str(details.user) || str(details.owner), str(details.schedule)].filter(Boolean).join(" · "),
    };
  }
  if (type === "linux-systemd-service") {
    // exec_start is a list (one entry per ExecStart= line); an empty list falls back to the description.
    return {
      title: str(details.unit_name) || name,
      detail: clip(firstInList(details, ["exec_start"]) ?? str(details.description)),
    };
  }
  // KnowledgeC: every row comes out of one knowledgeC.db. The stream and the subject app are what
  // separates "앱을 띄웠다" from "사파리를 봤다".
  if (type.startsWith("macos-knowledgec")) {
    const stream = str(details.stream);
    const bundle = firstStr(details, ["bundle_id", "source_bundle_id"]);
    const value = typeof details.value === "string" ? details.value : "";
    return {
      title: clip([stream, bundle].filter(Boolean).join(" ") || str(details.reason) || name),
      detail: clip([value !== bundle ? value : "", str(details.owner)].filter(Boolean).join(" · ")),
    };
  }
  // Windows Search index: thousands of candidates carved out of one Windows.edb.
  if (type.startsWith("windows-search-edb-pivot")) {
    const value = firstStr(details, ["candidate_value", "item_path", "url", "title", "file_name"]);
    return {
      title: clip(value ?? name),
      detail: [str(details.candidate_kind), clip(str(details.content_snippet))].filter(Boolean).join(" · "),
    };
  }
  if (type.startsWith("windows-search-edb-page-candidate")) {
    const page = num(details.page_index);
    const first = firstInList(details, ["path_candidates", "url_candidates", "content_candidates"]);
    const where = page !== null ? `페이지 ${page}` : "";
    return { title: clip(first ?? where ?? name), detail: first ? where : "" };
  }
  // KakaoTalk memory residue: one dump, many carved rows.
  if (type.startsWith("kakaotalk-memory-message")) {
    return {
      title: clip(str(details.message) || name),
      detail: [str(details.author_id), str(details.chat_id)].filter(Boolean).join(" · "),
    };
  }
  // Dumps, key/SQLite candidates, residue sources and the run summary: the producer's Korean
  // display_label (dumps), else the type's Korean name; never the internal token (`dump-skipped`).
  if (type.startsWith("kakaotalk-memory-")) {
    return {
      title: str(details.display_label) || artifactTypeLabel(type) || "카카오톡 메모리 분석 행",
      detail: [firstStr(details, ["sqlite_status", "status"]), name].filter(Boolean).join(" · "),
    };
  }
  if (type.endsWith("-entry") || type.endsWith("-schema-entry") || type.startsWith("amcache")) {
    const exe = firstStr(details, ["executable_path", "program_name", "decoded_name", "display_path"]);
    return { title: exe ? baseName(exe) || exe : name, detail: exe ?? "" };
  }
  if (type.startsWith("mobile-message")) {
    return {
      title: clip(firstStr(details, ["message_text_preview", "message_text"]) ?? name),
      detail: str(details.attachment_name),
    };
  }
  const generic = firstStr(details, [
    "title",
    "name",
    "entry_name",
    "file_name",
    "user_name",
    "app_name",
    "cache_name",
    "summary",
    "message",
  ]);
  return { title: generic ?? name, detail: generic && name !== generic ? name : "" };
}

const OFFSET_KEYS = [
  "evtx_record_offset",
  "record_offset",
  "source_offset",
  "chunk_offset",
  "cell_offset",
  "entry_offset",
  "offset",
];
const LENGTH_KEYS = ["evtx_record_size", "record_size", "source_length", "candidate_length", "length"];

/** Byte/record locator the viewer can jump to; undefined when the row has none. */
export function recordHighlight(details: Details): RecordHighlight | undefined {
  const out: RecordHighlight = {};
  for (const key of OFFSET_KEYS) {
    if (key === "source_offset" && details.source_offset_unit === "line") continue;
    const n = num(details[key]);
    if (n !== null) {
      out.offset = n;
      break;
    }
  }
  for (const key of LENGTH_KEYS) {
    const n = num(details[key]);
    if (n !== null) {
      out.length = n;
      break;
    }
  }
  // SQLite row locators: `table`/`rowid`, or `source_table`/`source_rowid` (ai_agent_editor,
  // email_clients, generic.py, …): either way the selected record's own row (D30-2).
  const table = strOrNull(details.table) ?? strOrNull(details.source_table);
  const rowid = num(details.rowid) ?? num(details.source_rowid);
  if (table && rowid !== null) {
    out.table = table;
    out.rowid = rowid;
  }
  const index = num(details.source_index);
  if (index !== null && index >= 0 && MAIL_FORMATS[str(details.source_format)] === true) {
    out.message = { index: index + 1 };
    const subject = strOrNull(details.subject);
    const messageId = strOrNull(details.message_id);
    if (subject) out.message.subject = subject;
    if (messageId) out.message.messageId = messageId;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}
