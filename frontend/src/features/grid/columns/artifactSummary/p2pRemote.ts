import { formatBytes, str } from "../common";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr, num } from "./values";

/** P2P / torrent and remote-access rows. */
export function p2pRemoteSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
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
  return undefined;
}
