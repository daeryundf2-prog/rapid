import { baseName, str, strOrNull } from "../common";
import { type ArtifactSummary, type Details, firstStr, num } from "./values";

/** Shell and usage traces: recent apps, Superfetch, registry, shellbags, shortcuts, media, file records. */
export function traceSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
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
  return undefined;
}
