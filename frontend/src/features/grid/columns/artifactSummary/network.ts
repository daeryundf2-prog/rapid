import { str } from "../common";
import { type ArtifactSummary, clip, count, type Details, dot, firstStr } from "./values";

/** WHY: evidence rows (artifacts/network_capture): 한 파일의 행 수천 건이 모두 같은 파일 이름이라 내용이 제목이다. */
export function networkSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  if (!type.startsWith("network-")) return undefined;
  if (type === "network-http-request") {
    return {
      title: clip(dot(str(details.method), firstStr(details, ["url", "host"]) ?? "") || name),
      detail: dot(str(details.client_address), str(details.user_agent)),
    };
  }
  if (type === "network-dns-query") {
    const answers = Array.isArray(details.answers) ? details.answers.join(", ") : "";
    return {
      title: clip(str(details.query_name) || name),
      detail: dot(str(details.client_address), answers || str(details.response_code_ko)),
    };
  }
  if (type === "network-conversation") {
    return {
      title: str(details.display_name) || name,
      detail: dot(str(details.service_by_port), str(details.encryption)),
    };
  }
  return {
    title: name,
    detail: dot(
      count(details.packet_count, "패킷"),
      count(details.http_request_count, "HTTP 요청"),
      count(details.dns_query_count, "DNS 질의"),
    ),
  };
}
