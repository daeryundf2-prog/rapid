import { artifactTypeLabel } from "../../../filters/typeLabels";
import { baseName, joinList, str } from "../common";
import { type ArtifactSummary, clip, type Details, firstInList, firstStr, num } from "./values";

export function systemLogSummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  // Linux rows: one file yields thousands of them (.bash_history, auth.log, audit.log), so the
  // title has to be the line itself. The generic branch below finds none of these keys and falls
  // back to the path basename, which made every row in the 항목 column read `.bash_history`.
  if (type === "linux-shell-history" || type === "macos-shell-history") {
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
  if (type === "linux-cron-entry" || type === "macos-cron-entry") {
    // `owner` is the crontab file name (/etc/cron.d/backup → "backup"); `user` is the run-as field
    // of /etc/crontab and /etc/cron.d/*. Only spool crontabs (no user field) are named after the user.
    // WHY: format: an at job file is named after a job number, not a user; its header gives the UID it runs under.
    const uid = str(details.uid);
    const runner = str(details.user) || (uid ? `UID ${uid}` : str(details.owner));
    return {
      title: clip(str(details.command) || name),
      detail: [runner, str(details.schedule)].filter(Boolean).join(" · "),
    };
  }
  if (type === "linux-systemd-service") {
    // exec_start is a list (one entry per ExecStart= line); an empty list falls back to the description.
    return {
      title: str(details.unit_name) || name,
      detail: clip(firstInList(details, ["exec_start"]) ?? str(details.description)),
    };
  }
  if (type === "linux-systemd-timer") {
    return {
      title: str(details.unit_name) || name,
      detail: [joinList(details.schedule), firstInList(details, ["exec_start"]) ?? str(details.activates)]
        .filter(Boolean)
        .join(" · "),
    };
  }
  if (type === "linux-package-event") {
    return {
      title: [str(details.package), str(details.version)].filter(Boolean).join(" ") || name,
      detail: [str(details.action), str(details.requested_by), clip(str(details.command_line))]
        .filter(Boolean)
        .join(" · "),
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
  if (type === "windows-search-missing-file" || type === "windows-search-indexed-file") {
    return {
      title: clip(firstStr(details, ["item_path", "file_name"]) ?? name),
      detail: [
        type === "windows-search-missing-file" ? "지금 증거에 없는 파일" : "",
        clip(str(details.body_excerpt)),
      ]
        .filter(Boolean)
        .join(" · "),
    };
  }
  if (type === "windows-search-indexed-page" || type === "windows-search-indexed-note") {
    return {
      title: clip(firstStr(details, ["title", "body_excerpt", "url"]) ?? name),
      detail: clip(firstStr(details, ["url", "note_app"]) ?? ""),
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
    return { title: clip(first ?? (where || name)), detail: first ? where : "" };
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
  return undefined;
}
