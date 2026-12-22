import { baseName, str } from "../common";
import { agentSummary } from "./agent";
import { eventChannel, eventMessage } from "./eventlog";
import { type ArtifactSummary, clip, type Details, firstStr, num } from "./values";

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

/** Event logs, agent turns, Prefetch, hive cells, WER, SAM and signature rows. */
export function windowsSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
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
  return undefined;
}
