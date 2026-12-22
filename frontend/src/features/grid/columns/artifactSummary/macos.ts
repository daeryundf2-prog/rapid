import { baseName, formatBytes, joinList, str } from "../common";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr, num } from "./values";

// WHY: format of the TCC artifact field `allowed`: true / false / "limited" / "unknown"; earlier runs wrote "" for unknown.
export function tccAccessLabel(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (value === true) return "허용";
  if (value === false) return "거부";
  return value === "limited" ? "제한적 허용" : "불명";
}

export function macosSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  // macOS 시스템 — macos.py: 격리 이벤트는 QuarantineEventsV2 하나(L299), TCC 권한은 TCC.db
  // 하나(L358)에서 전부 나온다. 받은 주소 / 권한을 요구한 앱이 행을 가른다.
  if (type === "macos-quarantine-event") {
    return {
      title: clip(firstStr(details, ["data_url", "origin_url", "source_url", "agent_name"]) ?? name),
      detail: dot(str(details.agent_name), str(details.sender_name), str(details.user)),
    };
  }
  if (type === "macos-tcc-permission") {
    const client = str(details.client);
    return {
      title: dot(str(details.service), client ? baseName(client) || client : "") || name,
      detail: dot(tccAccessLabel(details.allowed), str(details.auth_reason), client, str(details.owner)),
    };
  }
  if (type === "macos-launch-agent") {
    // collect_launch_agent_dir L505-520: label 은 plist 의 Label(없으면 파일 stem).
    return {
      title: firstStr(details, ["label"]) ?? name,
      detail: dot(
        str(details.program),
        str(details.owner),
        details.disabled === true ? "사용 안 함" : joinList(details.start_conditions),
      ),
    };
  }
  if (type === "macos-login-item") {
    return {
      title: firstStr(details, ["item_name", "program"]) ?? name,
      detail: dot(clip(str(details.program)), str(details.user), str(details.developer_name)),
    };
  }
  if (type === "macos-install-history") {
    return {
      title: [str(details.name), str(details.version)].filter(Boolean).join(" ") || name,
      detail: str(details.process_name),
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
  return undefined;
}
