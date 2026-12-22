import { formatBytes, isRecord, str } from "../common";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr } from "./values";

/** Cloud sync, Android and KakaoTalk (macOS) rows. */
export function cloudMobileSummary(
  type: string,
  details: Details,
  name: string,
): ArtifactSummary | undefined {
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
  return undefined;
}
